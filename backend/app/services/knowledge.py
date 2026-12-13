"""Knowledge base: documents, background embedding, and hybrid search.

Ingestion: text is redacted, chunked and stored at once (so keyword search works
immediately); a background job then embeds the chunks in small batches, committing
each batch, so a rate-limited or interrupted run resumes where it stopped.

Search combines two rankings with reciprocal rank fusion (RRF):
- vector: cosine similarity of the question's embedding to each chunk (HNSW index);
- keyword: PostgreSQL full-text match of any question term (GIN index).
Neither score needs calibrating against the other: RRF only uses each list's order.
"""

import hashlib
import io
import json
import logging
import re
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import Text, func, literal, or_, select
from sqlalchemy.orm import Session, selectinload

from app.ai.client import EmbeddingClient
from app.ai.provider import get_embedding_client
from app.ai.redact import redact
from app.core.config import get_settings
from app.core.errors import AppError, Conflict, NotFound, TooManyRequests
from app.knowledge.chunking import chunk_markdown
from app.models import DocumentChunk, Job, KnowledgeDocument, User
from app.models.enums import JobStatus
from app.models.knowledge import EMBEDDING_DIMENSIONS
from app.services import jobs, rate_limit

logger = logging.getLogger(__name__)

BUNDLED_DIR = Path(__file__).resolve().parents[1] / "knowledge" / "bundled"
EMBED_BATCH = 16
MAX_TEXT_BYTES = 2 * 1024 * 1024
MAX_PDF_BYTES = 5 * 1024 * 1024
MAX_PDF_PAGES = 150
# A PDF's size says little about the work it takes: page instructions are compressed, and
# a 140 KB file can expand into 70 MB of drawing operators that take 81 s and 3.7 GB of
# memory to extract. Text pages carry 10-50 KB of instructions, so these limits are
# generous for documents and fatal for bombs. Extraction costs ~1 s and ~50 MB per MB.
MAX_PDF_PAGE_CONTENT = 1_000_000  # decompressed bytes of instructions on one page
MAX_PDF_CONTENT = 8_000_000  # across the whole document
PDF_TIME_BUDGET_S = 20.0
PDF_DECOMPRESS_LIMIT = 10_000_000  # pypdf's own ceiling per stream (its default is 75 MB)
MAX_CHARS = 300_000
MAX_CHUNKS = 250  # keeps one upload inside the free embedding quota
CANDIDATES = 20  # per ranking, before fusion
RRF_K = 60
ALLOWED_EXTENSIONS = {".md", ".markdown", ".txt", ".pdf"}


class DocumentRejected(AppError):
    status_code = 422
    code = "document_rejected"


# --- bundled content -----------------------------------------------------------------


def _attack_markdown() -> tuple[str, str]:
    data = json.loads((BUNDLED_DIR / "attack-techniques.json").read_text())
    parts = [
        "# MITRE ATT&CK technique reference",
        f"Descriptions of the ATT&CK techniques SentinelAI's detection rules map to, plus "
        f"related techniques the runbooks mention. Source: {data['source']}, version "
        f"{data['version']}. {data['license']}.",
    ]
    for t in data["techniques"]:
        parts.append(
            f"## {t['id']} {t['name']}\n\nTactics: {', '.join(t['tactics'])}. "
            f"Reference: {t['url']}\n\n{t['description']}"
        )
    return "MITRE ATT&CK technique reference", "\n\n".join(parts)


def bundled_documents() -> list[tuple[str, str, str]]:
    """(origin, title, markdown) for every document that ships with the app."""
    docs = []
    for path in sorted((BUNDLED_DIR / "runbooks").glob("*.md")):
        text = path.read_text()
        title = text.splitlines()[0].lstrip("# ").strip()
        docs.append((f"runbook:{path.stem}", title, text))
    title, text = _attack_markdown()
    docs.append(("attack:techniques", title, text))
    return docs


def ensure_bundled(db: Session) -> dict[str, int]:
    """Load or refresh bundled documents, and queue embedding for anything not embedded.

    Idempotent; runs at every start. A bundled file whose text changed is replaced.
    """
    added = replaced = 0
    for origin, title, text in bundled_documents():
        existing = db.scalar(
            select(KnowledgeDocument).where(
                KnowledgeDocument.source == "bundled", KnowledgeDocument.origin == origin
            )
        )
        if (
            existing is not None
            and existing.content_hash == _hash(redact(text)[0])
            and _stored_headings(db, existing) == _fresh_headings(text)
        ):
            continue  # unchanged text, chunked the way the current chunker would
        if existing is not None:
            db.delete(existing)
            db.flush()
            replaced += 1
        else:
            added += 1
        add_document(db, title=title, source="bundled", origin=origin, text=text, queue=False)
    db.flush()
    queued = queue_missing_embeddings(db)
    return {"added": added, "replaced": replaced, "embedding_jobs_queued": queued}


def _stored_headings(db: Session, doc: KnowledgeDocument) -> list[str]:
    return list(
        db.scalars(
            select(DocumentChunk.heading)
            .where(DocumentChunk.document_id == doc.id)
            .order_by(DocumentChunk.position)
        )
    )


def _fresh_headings(text: str) -> list[str]:
    return [c.heading[:300] for c in chunk_markdown(redact(text.replace("\x00", ""))[0])]


def queue_missing_embeddings(db: Session) -> int:
    """Queue an embedding job for each document with unembedded chunks and no live job."""
    if get_embedding_client() is None:
        return 0
    docs = db.scalars(
        select(KnowledgeDocument)
        .outerjoin(Job, Job.id == KnowledgeDocument.job_id)
        .where(
            select(DocumentChunk.id)
            .where(
                DocumentChunk.document_id == KnowledgeDocument.id,
                DocumentChunk.embedding.is_(None),
            )
            .exists(),
            or_(
                KnowledgeDocument.job_id.is_(None),
                Job.status.in_([JobStatus.succeeded, JobStatus.failed]),
            ),
        )
    ).all()
    for doc in docs:
        _queue_embedding(db, doc, None)
    return len(docs)


# --- ingestion -----------------------------------------------------------------------


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _queue_embedding(db: Session, doc: KnowledgeDocument, user: User | None) -> None:
    doc.status = "processing"
    job = jobs.enqueue(
        db, "knowledge.embed", {"document_id": str(doc.id)}, user=user, max_attempts=5
    )
    db.flush()  # assigns job.id
    doc.job_id = job.id


def add_document(
    db: Session,
    *,
    title: str,
    source: str,
    origin: str,
    text: str,
    user: User | None = None,
    queue: bool = True,
) -> KnowledgeDocument:
    """Redact, chunk and store a document; queue its embedding when AI is on."""
    text, redacted = redact(text.replace("\x00", ""))
    if len(text) > MAX_CHARS:
        raise DocumentRejected(
            f"Document is too long ({len(text):,} characters; max {MAX_CHARS:,})."
        )
    content_hash = _hash(text)
    if db.scalar(
        select(KnowledgeDocument.id).where(KnowledgeDocument.content_hash == content_hash)
    ):
        raise Conflict("This document is already in the knowledge base.")
    chunks = chunk_markdown(text)
    if not chunks:
        raise DocumentRejected("The document contains no text.")
    if len(chunks) > MAX_CHUNKS:
        raise DocumentRejected(f"Document is too long ({len(chunks)} sections; max {MAX_CHUNKS}).")
    doc = KnowledgeDocument(
        title=title[:200],
        source=source,
        origin=origin[:255],
        content_hash=content_hash,
        status="ready",
        char_count=len(text),
        chunk_count=len(chunks),
        redacted_count=redacted,
        uploaded_by_id=user.id if user else None,
    )
    doc.chunks = [
        DocumentChunk(
            position=i,
            heading=c.heading[:300],
            content=c.content,
            token_count=c.token_count,
        )
        for i, c in enumerate(chunks)
    ]
    db.add(doc)
    db.flush()
    if queue and get_embedding_client() is not None:
        _queue_embedding(db, doc, user)
    return doc


# pypdf's per-stream ceilings, lowered for the duration of one extraction (scoped to the
# current context, so nothing else in the process is affected).
PYPDF_LIMITS = {
    "zlib_maximum_output_length": PDF_DECOMPRESS_LIMIT,
    "lzw_maximum_output_length": PDF_DECOMPRESS_LIMIT,
    "run_length_maximum_output_length": PDF_DECOMPRESS_LIMIT,
    "brotli_maximum_output_length": PDF_DECOMPRESS_LIMIT,
    "array_based_stream_maximum_output_length": PDF_DECOMPRESS_LIMIT,
    "maximum_declared_stream_length": PDF_DECOMPRESS_LIMIT,
    "jbig2_maximum_output_length": PDF_DECOMPRESS_LIMIT,
}


def _extract_pdf(data: bytes) -> str:
    import pypdf

    with pypdf.apply_configuration(**PYPDF_LIMITS):
        return _extract_pdf_limited(data)


def _extract_pdf_limited(data: bytes) -> str:
    from pypdf import PdfReader

    too_complex = DocumentRejected(
        "The PDF is too complex to read safely (its pages hold far more drawing or text "
        "instructions than a document needs). Export it as text or a simpler PDF."
    )
    started = time.monotonic()
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise DocumentRejected("Encrypted PDFs aren't supported.")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise DocumentRejected(f"PDF has too many pages (max {MAX_PDF_PAGES}).")
        # Measure every page's instructions before parsing any: decompressing is cheap,
        # parsing is what costs time and memory.
        content_total = 0
        for page in reader.pages:
            contents = page.get_contents()
            size = len(contents.get_data()) if contents is not None else 0
            content_total += size
            if size > MAX_PDF_PAGE_CONTENT or content_total > MAX_PDF_CONTENT:
                raise too_complex
        pages = []
        total = 0
        for page in reader.pages:
            text = page.extract_text() or ""
            if time.monotonic() - started > PDF_TIME_BUDGET_S:
                raise DocumentRejected("The PDF took too long to read. Try a text export.")
            total += len(text)
            if total > MAX_CHARS:
                raise DocumentRejected(f"PDF text is too long (max {MAX_CHARS:,} characters).")
            pages.append(text)
    except DocumentRejected:
        raise
    except Exception as exc:  # malformed files raise many different errors
        if type(exc).__name__ == "LimitReachedError":  # a stream expands past the ceiling
            raise too_complex from exc
        raise DocumentRejected("The PDF couldn't be read.") from exc
    return "\n\n".join(p.strip() for p in pages if p.strip())


def upload_document(
    db: Session, *, filename: str, data: bytes, title: str | None, user: User
) -> KnowledgeDocument:
    """Accept an admin's Markdown, text or PDF file. The filename is display-only."""
    name = Path(filename or "document").name
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise DocumentRejected("Only .md, .txt and .pdf files are accepted.")
    if ext == ".pdf":
        if len(data) > MAX_PDF_BYTES:
            raise DocumentRejected("PDF is larger than 5 MB.")
        if not data.startswith(b"%PDF-"):
            raise DocumentRejected("The file's content isn't a PDF.")
        text = _extract_pdf(data)
    else:
        if len(data) > MAX_TEXT_BYTES:
            raise DocumentRejected("Text file is larger than 2 MB.")
        if b"\x00" in data[:8192]:
            raise DocumentRejected("The file looks binary, not text.")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise DocumentRejected("The file isn't UTF-8 text.") from exc
    first_heading = next(
        (ln.lstrip("# ").strip() for ln in text.splitlines() if ln.startswith("# ")), None
    )
    resolved_title = (title or "").strip() or first_heading or Path(name).stem
    return add_document(
        db, title=resolved_title, source="uploaded", origin=name, text=text, user=user
    )


class TokenPacer:
    """Keeps background embedding under a tokens-per-minute budget by waiting before a
    batch that would exceed it. Free tiers reject bursts (HTTP 429) rather than queue
    them, and a whole knowledge base embedded at once is exactly such a burst."""

    WINDOW = 60.0

    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self._clock, self._sleep = clock, sleep
        self._sent: deque[tuple[float, int]] = deque()
        self._lock = threading.Lock()

    def wait(self, tokens: int, budget: int) -> float:
        """Block until `tokens` fit in the budget, record them, return seconds waited."""
        waited = 0.0
        with self._lock:
            while True:
                now = self._clock()
                while self._sent and now - self._sent[0][0] >= self.WINDOW:
                    self._sent.popleft()
                used = sum(n for _, n in self._sent)
                if not self._sent or used + tokens <= budget:
                    self._sent.append((now, tokens))
                    return waited
                pause = self.WINDOW - (now - self._sent[0][0]) + 0.1
                self._sleep(pause)
                waited += pause


pacer = TokenPacer()


def _batches(chunks: list[DocumentChunk], budget: int) -> list[list[DocumentChunk]]:
    """Up to EMBED_BATCH chunks per request, and at most half the per-minute budget."""
    batches: list[list[DocumentChunk]] = []
    current: list[DocumentChunk] = []
    tokens = 0
    for chunk in chunks:
        if current and (len(current) >= EMBED_BATCH or tokens + chunk.token_count > budget // 2):
            batches.append(current)
            current, tokens = [], 0
        current.append(chunk)
        tokens += chunk.token_count
    if current:
        batches.append(current)
    return batches


@jobs.handler("knowledge.embed")
def embed_document(db: Session, payload: dict) -> dict:
    doc = db.get(KnowledgeDocument, uuid.UUID(payload["document_id"]))
    if doc is None:
        return {"skipped": "document deleted"}
    embedder = get_embedding_client()
    if embedder is None:
        doc.status = "ready"
        return {"skipped": "embeddings are off; keyword search only"}
    if embedder.dimensions != EMBEDDING_DIMENSIONS:
        raise RuntimeError(
            f"Embedding size {embedder.dimensions} doesn't match the database "
            f"({EMBEDDING_DIMENSIONS})."
        )
    pending = db.scalars(
        select(DocumentChunk)
        .where(DocumentChunk.document_id == doc.id, DocumentChunk.embedding.is_(None))
        .order_by(DocumentChunk.position)
    ).all()
    budget = get_settings().embedding_tokens_per_minute
    for batch in _batches(list(pending), budget):
        texts = [embedding_text(doc.title, c.heading, c.content) for c in batch]
        # Titles and headings are sent too, so count them; ~4 characters per token.
        pacer.wait(sum(len(t) for t in texts) // 4 + 1, budget)
        vectors = embedder.embed(texts)
        for chunk, vector in zip(batch, vectors, strict=True):
            chunk.embedding = vector
        db.commit()  # keep finished batches if a later one fails
    doc.status = "ready"
    doc.error = None
    doc.embedding_model = embedder.model
    return {"embedded": len(pending)}


def embedding_text(title: str, heading: str, content: str) -> str:
    return f"{title}\n{heading}\n\n{content}" if heading else f"{title}\n\n{content}"


# --- reading -------------------------------------------------------------------------


def display_status(doc: KnowledgeDocument, job: Job | None) -> tuple[str, str | None]:
    """'processing' becomes 'failed' once its embedding job gave up."""
    if doc.status == "processing" and job is not None and job.status == JobStatus.failed:
        return "failed", job.last_error
    return doc.status, doc.error


def list_documents(db: Session) -> list[tuple[KnowledgeDocument, Job | None, int]]:
    embedded = (
        select(func.count())
        .where(
            DocumentChunk.document_id == KnowledgeDocument.id, DocumentChunk.embedding.is_not(None)
        )
        .scalar_subquery()
    )
    rows = db.execute(
        select(KnowledgeDocument, Job, embedded)
        .outerjoin(Job, Job.id == KnowledgeDocument.job_id)
        .order_by(KnowledgeDocument.source, KnowledgeDocument.title)
    ).all()
    return [(d, j, n) for d, j, n in rows]


def get_document(db: Session, document_id: uuid.UUID) -> KnowledgeDocument:
    doc = db.scalar(
        select(KnowledgeDocument)
        .options(selectinload(KnowledgeDocument.chunks))
        .where(KnowledgeDocument.id == document_id)
    )
    if doc is None:
        raise NotFound("Document not found.")
    return doc


def delete_document(db: Session, document_id: uuid.UUID) -> KnowledgeDocument:
    doc = get_document(db, document_id)
    if doc.source == "bundled":
        raise Conflict("Bundled documents can't be deleted; they're restored at every start.")
    db.delete(doc)
    return doc


def query_embedder(db: Session) -> EmbeddingClient | None:
    """The embedder for one question, if AI is on and the daily budget allows; else None
    (search then uses keywords only, which still works)."""
    embedder = get_embedding_client()
    if embedder is None:
        return None
    try:
        rate_limit.reserve(db, rate_limit.embeddings_site_wide(), "all")
    except TooManyRequests:
        db.rollback()
        return None
    db.commit()
    return embedder


# --- search --------------------------------------------------------------------------


@dataclass
class Hit:
    chunk: DocumentChunk
    document: KnowledgeDocument
    score: float
    similarity: float | None = None  # cosine similarity, when found by the vector ranking
    keyword_terms: list[str] = field(default_factory=list)  # question terms it contains


_IDENTIFIER = re.compile(r"\d")


def _query_terms(db: Session, query: str) -> list[str]:
    return list(db.scalar(select(func.tsvector_to_array(func.to_tsvector("english", query)))) or [])


def search(
    db: Session,
    query: str,
    *,
    embedder: EmbeddingClient | None,
    limit: int = 6,
    min_similarity: float | None = None,
    per_document: int | None = None,
) -> list[Hit]:
    """Hybrid search. Only relevant hits are returned: semantically close (similarity at
    or above the threshold) or a strong keyword match.

    per_document caps how many of the results come from one document, so one large
    reference (the ATT&CK entries) can't fill every slot and crowd out a runbook that
    also answers the question. Skipped passages backfill any slots left over, so the cap
    never returns fewer results than it would without it."""
    query = query.strip()[:1000]
    if not query:
        return []
    threshold = get_settings().rag_min_similarity if min_similarity is None else min_similarity
    ranks: dict[int, float] = {}
    similarity: dict[int, float] = {}
    keyword: dict[int, list[str]] = {}

    if embedder is not None:
        vector = embedder.embed([query])[0]
        distance = DocumentChunk.embedding.cosine_distance(vector)
        rows = db.execute(
            select(DocumentChunk.id, (1 - distance).label("similarity"))
            .where(DocumentChunk.embedding.is_not(None))
            .order_by(distance)
            .limit(CANDIDATES)
        ).all()
        kept = [(cid, float(sim)) for cid, sim in rows if float(sim) >= threshold]
        for rank, (cid, sim) in enumerate(kept, start=1):
            ranks[cid] = ranks.get(cid, 0.0) + 1.0 / (RRF_K + rank)
            similarity[cid] = sim

    terms = _query_terms(db, query)
    if terms:
        # Any term may match (OR), ranked by cover density; then require either two
        # matching terms or one identifier-like term (T1059.001, 4625, a hostname).
        tsquery = func.to_tsquery(
            "english",
            literal(" | ".join("'" + t.replace("'", "''") + "'" for t in terms), Text),
        )
        rows = db.execute(
            select(
                DocumentChunk.id,
                func.tsvector_to_array(DocumentChunk.search).label("lexemes"),
            )
            .where(DocumentChunk.search.op("@@")(tsquery))
            .order_by(func.ts_rank_cd(DocumentChunk.search, tsquery).desc())
            .limit(CANDIDATES)
        ).all()
        needed = min(2, len(terms))
        candidates = []
        for position, (cid, lexemes) in enumerate(rows):
            matched = [t for t in terms if t in set(lexemes)]
            identifiers = sum(1 for t in matched if _IDENTIFIER.search(t))
            if len(matched) >= needed or identifiers:
                candidates.append((-identifiers, -len(matched), position, cid, matched))
        # An exact identifier (T1110.003, 4625, a hostname) is the strongest keyword signal,
        # then how many question terms a chunk contains, then Postgres's cover density.
        # (Found by the evaluation set: generic words like "ATT&CK technique" matched every
        # chunk of the reference and pushed the one with the asked-for ID down to 7th.)
        for rank, (*_, cid, matched) in enumerate(sorted(candidates), start=1):
            ranks[cid] = ranks.get(cid, 0.0) + 1.0 / (RRF_K + rank)
            keyword[cid] = matched

    ordered = sorted(ranks, key=ranks.__getitem__, reverse=True)
    if per_document is None:
        top = ordered[:limit]
    else:
        top = _cap_per_document(db, ordered, limit, per_document)
    if not top:
        return []
    chunks = {
        c.id: c
        for c in db.scalars(
            select(DocumentChunk)
            .options(selectinload(DocumentChunk.document))
            .where(DocumentChunk.id.in_(top))
        )
    }
    return [
        Hit(
            chunk=chunks[cid],
            document=chunks[cid].document,
            score=round(ranks[cid], 5),
            similarity=round(similarity[cid], 4) if cid in similarity else None,
            keyword_terms=keyword.get(cid, []),
        )
        for cid in top
        if cid in chunks
    ]


def _cap_per_document(db: Session, ordered: list[int], limit: int, cap: int) -> list[int]:
    if not ordered:
        return []
    owner = dict(
        db.execute(
            select(DocumentChunk.id, DocumentChunk.document_id).where(DocumentChunk.id.in_(ordered))
        ).all()
    )
    chosen: list[int] = []
    skipped: list[int] = []
    per_doc: dict[Any, int] = {}
    for cid in ordered:
        if len(chosen) == limit:
            break
        doc = owner.get(cid)
        if per_doc.get(doc, 0) < cap:
            per_doc[doc] = per_doc.get(doc, 0) + 1
            chosen.append(cid)
        else:
            skipped.append(cid)
    chosen += skipped[: limit - len(chosen)]
    # Keep relevance order for the model and the citations.
    rank = {cid: i for i, cid in enumerate(ordered)}
    return sorted(chosen, key=rank.__getitem__)


__all__ = [
    "DocumentRejected",
    "Hit",
    "add_document",
    "bundled_documents",
    "delete_document",
    "ensure_bundled",
    "get_document",
    "list_documents",
    "search",
    "upload_document",
]
