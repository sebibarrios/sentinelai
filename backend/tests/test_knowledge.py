"""Knowledge base: chunking, bundled content, background embedding, hybrid search, uploads."""

import pytest
from sqlalchemy import func, select

from app.ai.client import AIUnavailable, HashingEmbedder
from app.knowledge.chunking import MAX_TOKENS, chunk_markdown, estimate_tokens
from app.models import AuditLog, DocumentChunk, Job, KnowledgeDocument
from app.models.enums import JobStatus, Role
from app.services import jobs, knowledge

API = "/api/v1"


def _pdf(text: str) -> bytes:
    """A minimal one-page PDF with one line of text."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<</Type/Catalog/Pages 2 0 R>>",
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R"
        b"/Resources<</Font<</F1 5 0 R>>>>>>",
        b"<</Length " + str(len(stream)).encode() + b">>stream\n" + stream + b"\nendstream",
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
    out += f"trailer<</Size {len(objects) + 1}/Root 1 0 R>>\nstartxref\n{xref}\n%%EOF".encode()
    return bytes(out)


@pytest.fixture
def embedder(monkeypatch):
    """Offline embeddings for the services that look the client up themselves."""
    e = HashingEmbedder(768)
    monkeypatch.setattr(knowledge, "get_embedding_client", lambda: e)
    return e


@pytest.fixture
def admin_client(make_user, login):
    make_user("admin@example.com", Role.admin)
    return login("admin@example.com")


def _run_jobs():
    while jobs.run_one():
        pass


# --- chunking --------------------------------------------------------------------------


def test_chunks_follow_headings_and_respect_the_size_limit():
    long_section = "\n\n".join(f"Step {i}. " + "Check the logs carefully. " * 40 for i in range(8))
    text = (
        "# Playbook\n\nShort intro.\n\n## Detect\n\n" + "Look for 4625 events. " * 20 + "\n\n"
        "## Contain\n\n" + long_section + "\n\n```\n# not a heading inside code\n```\n"
    )
    chunks = chunk_markdown(text)
    assert all(c.token_count <= MAX_TOKENS for c in chunks)
    # The tiny intro rides along with the next section instead of being its own chunk, and
    # the chunk is named after that section (found by the evaluation set: the merged chunk
    # was labelled with the document title, hiding its "Recognize it" section).
    assert chunks[0].heading == "Playbook > Detect" and "Short intro." in chunks[0].content
    assert "4625" in chunks[0].content
    contain = [c for c in chunks if c.heading == "Playbook > Contain"]
    assert len(contain) >= 2
    # Consecutive pieces of a long section overlap, so a boundary fact appears whole once.
    tail = contain[0].content.split(". ")[-2]
    assert tail in contain[1].content
    assert "# not a heading inside code" in contain[-1].content


def test_unbreakable_text_is_still_split():
    chunks = chunk_markdown("A" * 10_000)
    assert len(chunks) >= 3 and all(c.token_count <= MAX_TOKENS for c in chunks)
    assert estimate_tokens("abcd" * 10) == 10


# --- bundled content and embedding ---------------------------------------------------


def test_bundled_documents_load_once_and_refresh_when_changed(db, monkeypatch):
    first = knowledge.ensure_bundled(db)
    db.commit()
    assert first["added"] == 6  # five runbooks and the ATT&CK reference
    assert knowledge.ensure_bundled(db) == {"added": 0, "replaced": 0, "embedding_jobs_queued": 0}

    original = knowledge.bundled_documents()
    changed = [
        (o, t, txt + "\n\nUpdated." if o == "runbook:phishing" else txt) for o, t, txt in original
    ]
    monkeypatch.setattr(knowledge, "bundled_documents", lambda: changed)
    assert knowledge.ensure_bundled(db)["replaced"] == 1
    db.commit()
    assert db.scalar(select(func.count()).select_from(KnowledgeDocument)) == 6

    attack = db.scalar(
        select(KnowledgeDocument).where(KnowledgeDocument.origin == "attack:techniques")
    )
    headings = {c.heading for c in attack.chunks}
    assert any("T1059.001 PowerShell" in h for h in headings)
    assert "MITRE" in attack.chunks[0].content  # attribution is part of the document


def test_embedding_job_embeds_every_chunk_and_resumes_after_a_failure(db, monkeypatch, embedder):
    knowledge.ensure_bundled(db)
    db.commit()
    assert db.scalar(select(func.count()).select_from(Job)) == 6
    assert all(d.job_id for d in db.scalars(select(KnowledgeDocument)))

    calls = {"n": 0}
    real = embedder.embed

    def flaky(texts):
        calls["n"] += 1
        if calls["n"] == 2:
            raise AIUnavailable("rate limited")
        return real(texts)

    monkeypatch.setattr(embedder, "embed", flaky)
    attack = db.scalar(
        select(KnowledgeDocument).where(KnowledgeDocument.origin == "attack:techniques")
    )
    assert attack.chunk_count > knowledge.EMBED_BATCH  # needs more than one batch
    _run_jobs()
    db.expire_all()
    # The failed job kept its finished batches and was retried later; force the retry now.
    db.execute(Job.__table__.update().values(run_after=func.now()))
    db.commit()
    _run_jobs()
    db.expire_all()
    missing = db.scalar(
        select(func.count()).select_from(DocumentChunk).where(DocumentChunk.embedding.is_(None))
    )
    assert missing == 0
    assert all(d.status == "ready" for d in db.scalars(select(KnowledgeDocument)))
    assert all(d.embedding_model == embedder.model for d in db.scalars(select(KnowledgeDocument)))


def test_embedding_is_paced_under_the_tokens_per_minute_budget():
    clock = [0.0]
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    pacer = knowledge.TokenPacer(clock=lambda: clock[0], sleep=sleep)
    assert pacer.wait(600, budget=1000) == 0
    clock[0] += 10
    assert pacer.wait(300, budget=1000) == 0  # 900 of 1000 used this minute
    waited = pacer.wait(600, budget=1000)  # would exceed: waits for the first to expire
    assert waited == pytest.approx(50.1) and clock[0] == pytest.approx(60.1)
    assert pacer.wait(2000, budget=1000) > 0  # oversized batch still goes, alone


def test_batches_respect_count_and_token_limits():
    chunks = [DocumentChunk(position=i, heading="", content="x", token_count=300) for i in range(7)]
    sizes = [len(b) for b in knowledge._batches(chunks, budget=2000)]
    assert sizes == [3, 3, 1]  # at most half the budget (1000 tokens) per request
    many = [DocumentChunk(position=i, heading="", content="x", token_count=1) for i in range(40)]
    assert [len(b) for b in knowledge._batches(many, budget=20_000)] == [16, 16, 8]


def test_a_job_that_gives_up_shows_the_document_as_failed(db, monkeypatch, embedder, admin_client):
    def broken(_texts):
        raise AIUnavailable("The embedding service request failed.")

    monkeypatch.setattr(embedder, "embed", broken)
    r = admin_client.post(
        f"{API}/knowledge/documents", files={"file": ("notes.md", b"# Notes\n\n" + b"text " * 50)}
    )
    assert r.status_code == 201 and r.json()["status"] == "processing"
    db.execute(Job.__table__.update().values(max_attempts=1))
    db.commit()
    _run_jobs()
    docs = admin_client.get(f"{API}/knowledge/documents").json()
    assert docs[0]["status"] == "failed" and "embedding service" in docs[0]["error"]
    assert db.scalar(select(Job.status)) == JobStatus.failed


def test_missing_embeddings_are_queued_when_ai_becomes_available(db, monkeypatch):
    monkeypatch.setattr(knowledge, "get_embedding_client", lambda: None)
    knowledge.ensure_bundled(db)
    db.commit()
    assert db.scalar(select(func.count()).select_from(Job)) == 0  # keyword search only
    monkeypatch.setattr(knowledge, "get_embedding_client", lambda: HashingEmbedder(768))
    assert knowledge.ensure_bundled(db)["embedding_jobs_queued"] == 6


# --- search --------------------------------------------------------------------------


def test_hybrid_search_finds_identifiers_meaning_and_nothing_off_topic(db, embedder):
    knowledge.ensure_bundled(db)
    db.commit()
    _run_jobs()

    hits = knowledge.search(db, "what is T1059.001", embedder=embedder)
    assert any("T1059.001" in h.chunk.heading for h in hits)
    assert all("t1059.001" in h.keyword_terms or h.similarity for h in hits)

    hits = knowledge.search(db, "event 4625", embedder=None)
    assert hits and all("4625" in h.keyword_terms for h in hits)

    # The vector ranking alone (keywords can't match a question with no shared terms).
    hits = knowledge.search(
        db, "containment steps for password spraying", embedder=embedder, min_similarity=0.2
    )
    assert any(h.similarity is not None for h in hits)
    assert any("Brute force" in h.document.title for h in hits)

    assert knowledge.search(db, "best pizza in town", embedder=embedder) == []
    assert knowledge.search(db, "   ", embedder=embedder) == []


def test_search_endpoint_is_open_to_viewers_and_rate_limited(
    db, client, make_user, login, monkeypatch
):
    from app.core.config import get_settings

    knowledge.ensure_bundled(db)
    db.commit()
    make_user("viewer@example.com", Role.viewer)
    login("viewer@example.com")
    r = client.get(f"{API}/knowledge/search", params={"q": "DNS tunneling TXT records"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "keyword_only"  # no AI key in tests
    assert any("DNS tunneling" in h["document_title"] for h in body["hits"])

    monkeypatch.setattr(get_settings(), "knowledge_searches_per_hour", 1)
    assert client.get(f"{API}/knowledge/search", params={"q": "x"}).status_code == 429


def test_search_falls_back_to_keywords_when_the_provider_fails(
    db, client, make_user, login, monkeypatch
):
    """A provider outage while embedding the query must not turn search into a 500."""

    class Down(HashingEmbedder):
        def embed(self, texts):
            raise AIUnavailable("provider down")

    knowledge.ensure_bundled(db)
    db.commit()
    monkeypatch.setattr(knowledge, "get_embedding_client", lambda: Down(768))
    make_user("viewer@example.com", Role.viewer)
    login("viewer@example.com")
    r = client.get(f"{API}/knowledge/search", params={"q": "DNS tunneling TXT records"})
    assert r.status_code == 200
    assert r.json()["mode"] == "keyword_only"
    assert r.json()["hits"]


def test_embedding_budget_falls_back_to_keywords(db, embedder, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "embedding_requests_per_day_site_wide", 1)
    assert knowledge.query_embedder(db) is embedder
    assert knowledge.query_embedder(db) is None


# --- uploads -------------------------------------------------------------------------


def test_admin_uploads_markdown_text_and_pdf_with_secrets_masked(db, admin_client, embedder):
    md = b"# Lateral movement\n\nCheck RDP logons (event 4624 type 10). password=Hunter22 here.\n"
    r = admin_client.post(f"{API}/knowledge/documents", files={"file": ("lateral.md", md)})
    assert r.status_code == 201, r.text
    doc = r.json()
    assert doc["title"] == "Lateral movement" and doc["source"] == "uploaded"
    assert doc["redacted_count"] == 1 and doc["status"] == "processing"
    _run_jobs()
    detail = admin_client.get(f"{API}/knowledge/documents/{doc['id']}").json()
    assert detail["status"] == "ready" and detail["embedded_chunks"] == detail["chunk_count"]
    assert "Hunter22" not in str(detail) and "[REDACTED:password]" in detail["chunks"][0]["content"]

    r = admin_client.post(
        f"{API}/knowledge/documents",
        files={"file": ("notes.txt", b"Plain text notes about beaconing to 198.51.100.200.")},
        data={"title": "Beacon notes"},
    )
    assert r.status_code == 201 and r.json()["title"] == "Beacon notes"

    r = admin_client.post(
        f"{API}/knowledge/documents",
        files={"file": ("guide.pdf", _pdf("Kerberoasting shows as event 4769 with RC4"))},
    )
    assert r.status_code == 201, r.text
    pdf_doc = admin_client.get(f"{API}/knowledge/documents/{r.json()['id']}").json()
    assert "event 4769" in pdf_doc["chunks"][0]["content"]

    actions = db.scalars(select(AuditLog.action)).all()
    assert actions.count("knowledge.added") == 3


@pytest.mark.parametrize(
    ("filename", "content", "status", "code"),
    [
        ("tool.exe", b"MZ\x90\x00", 422, "document_rejected"),
        ("notes.md", b"\x00\x01binary", 422, "document_rejected"),
        ("notes.md", b"\xff\xfe\xfa not utf8", 422, "document_rejected"),
        ("fake.pdf", b"just text pretending", 422, "document_rejected"),
        ("broken.pdf", b"%PDF-1.4 garbage that is not a pdf", 422, "document_rejected"),
        ("empty.md", b"   \n\n  ", 422, "document_rejected"),
    ],
)
def test_bad_uploads_are_rejected_and_audited(db, admin_client, filename, content, status, code):
    r = admin_client.post(f"{API}/knowledge/documents", files={"file": (filename, content)})
    assert r.status_code == status and r.json()["error"]["code"] == code
    assert db.scalar(select(func.count()).select_from(KnowledgeDocument)) == 0
    assert "knowledge.rejected" in db.scalars(select(AuditLog.action)).all()


def test_duplicates_and_permissions(db, client, make_user, login, admin_client):
    files = {"file": ("a.md", b"# A\n\nSome useful guidance for analysts about alerts.")}
    assert admin_client.post(f"{API}/knowledge/documents", files=files).status_code == 201
    r = admin_client.post(f"{API}/knowledge/documents", files=files)
    assert r.status_code == 409

    make_user("analyst@example.com", Role.analyst)
    login("analyst@example.com")
    assert client.post(f"{API}/knowledge/documents", files=files).status_code == 403
    assert client.get(f"{API}/knowledge/documents").status_code == 200


def test_uploaded_documents_can_be_deleted_but_bundled_ones_cannot(db, admin_client):
    knowledge.ensure_bundled(db)
    db.commit()
    r = admin_client.post(
        f"{API}/knowledge/documents", files={"file": ("x.md", b"# X\n\nTemporary document text.")}
    )
    doc_id = r.json()["id"]
    assert admin_client.delete(f"{API}/knowledge/documents/{doc_id}").status_code == 204
    assert admin_client.get(f"{API}/knowledge/documents/{doc_id}").status_code == 404

    bundled = admin_client.get(f"{API}/knowledge/documents").json()[0]
    assert bundled["source"] == "bundled"
    assert admin_client.delete(f"{API}/knowledge/documents/{bundled['id']}").status_code == 409
    assert "knowledge.deleted" in db.scalars(select(AuditLog.action)).all()


def test_bundled_documents_are_rechunked_when_the_chunker_changes(db):
    """Unchanged text chunked by an older chunker is replaced at the next start, so a
    chunking fix reaches documents that were already loaded."""
    from app.models import DocumentChunk

    knowledge.ensure_bundled(db)
    db.commit()
    chunk = db.query(DocumentChunk).order_by(DocumentChunk.id).first()
    chunk.heading = "stale heading"
    db.commit()
    assert knowledge.ensure_bundled(db)["replaced"] == 1
    db.commit()
    assert knowledge.ensure_bundled(db) == {"added": 0, "replaced": 0, "embedding_jobs_queued": 0}


def test_a_per_document_cap_mixes_sources_without_losing_results(db):
    """One large reference (the ATT&CK entries) can't fill every slot; if there aren't
    enough other documents, the skipped passages fill the rest."""
    knowledge.ensure_bundled(db)
    db.commit()
    question = "Which trusted Windows programs do attackers abuse to download or run code?"
    plain = knowledge.search(db, question, embedder=None, limit=6)
    capped = knowledge.search(db, question, embedder=None, limit=6, per_document=2)
    per_doc: dict[str, int] = {}
    for hit in capped:
        per_doc[hit.document.title] = per_doc.get(hit.document.title, 0) + 1
    assert len(capped) == len(plain)
    assert max(per_doc.values()) <= 2 or len(per_doc) == 1
    assert any(t.startswith("Runbook: Malware") for t in per_doc)
    # Results stay in relevance order.
    scores = [h.score for h in capped]
    assert scores == sorted(scores, reverse=True)
    # With a single matching document, the cap backfills instead of returning fewer.
    only = knowledge.search(db, "T1110.003", embedder=None, limit=3, per_document=1)
    assert len(only) == len(knowledge.search(db, "T1110.003", embedder=None, limit=3))
