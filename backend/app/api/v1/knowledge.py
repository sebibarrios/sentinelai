import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.ai.client import AIUnavailable
from app.api.deps import Admin, Viewer
from app.api.v1.uploads import _read_limited
from app.core.config import get_settings
from app.core.errors import AppError
from app.db.session import get_db
from app.models import Job, KnowledgeDocument, User
from app.schemas.knowledge import ChunkOut, DocumentDetail, DocumentOut, SearchOut
from app.services import audit, knowledge, rate_limit
from app.services.audit import Action

router = APIRouter(prefix="/knowledge", tags=["knowledge"])

MAX_UPLOAD_BYTES = knowledge.MAX_PDF_BYTES


def _out(doc: KnowledgeDocument, job: Job | None, embedded: int) -> dict:
    status_, error = knowledge.display_status(doc, job)
    return {
        "id": doc.id,
        "title": doc.title,
        "source": doc.source,
        "origin": doc.origin,
        "status": status_,
        "error": error,
        "char_count": doc.char_count,
        "chunk_count": doc.chunk_count,
        "embedded_chunks": embedded,
        "redacted_count": doc.redacted_count,
        "embedding_model": doc.embedding_model,
        "created_at": doc.created_at,
        "updated_at": doc.updated_at,
    }


@router.get("/documents", response_model=list[DocumentOut])
def list_documents(_: User = Viewer, db: Session = Depends(get_db)) -> list[dict]:
    return [_out(d, j, n) for d, j, n in knowledge.list_documents(db)]


@router.get("/documents/{document_id}", response_model=DocumentDetail)
def get_document(document_id: uuid.UUID, _: User = Viewer, db: Session = Depends(get_db)) -> dict:
    doc = knowledge.get_document(db, document_id)
    job = db.get(Job, doc.job_id) if doc.job_id else None
    chunks = [
        ChunkOut(
            id=c.id,
            position=c.position,
            heading=c.heading,
            content=c.content,
            token_count=c.token_count,
            embedded=c.embedding is not None,
        )
        for c in doc.chunks
    ]
    embedded = sum(c.embedded for c in chunks)
    return {**_out(doc, job, embedded), "chunks": chunks}


@router.post("/documents", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    file: UploadFile = File(..., description="Markdown, text or PDF"),
    title: str | None = Form(None, max_length=200),
    user: User = Admin,
    db: Session = Depends(get_db),
) -> dict:
    filename = (file.filename or "document")[:255]
    try:
        data = await _read_limited(file, MAX_UPLOAD_BYTES)
        doc = knowledge.upload_document(db, filename=filename, data=data, title=title, user=user)
    except AppError as exc:
        db.rollback()
        audit.record(
            db,
            Action.knowledge_rejected,
            request=request,
            actor=user,
            details={"filename": filename[:200], "reason": exc.code},
        )
        db.commit()
        raise
    audit.record(
        db,
        Action.knowledge_added,
        request=request,
        actor=user,
        target_type="knowledge_document",
        target_id=doc.id,
        details={"title": doc.title, "chunks": doc.chunk_count, "redacted": doc.redacted_count},
    )
    db.commit()
    db.refresh(doc)
    job = db.get(Job, doc.job_id) if doc.job_id else None
    return _out(doc, job, 0)


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    document_id: uuid.UUID, request: Request, user: User = Admin, db: Session = Depends(get_db)
) -> Response:
    doc = knowledge.delete_document(db, document_id)
    audit.record(
        db,
        Action.knowledge_deleted,
        request=request,
        actor=user,
        target_type="knowledge_document",
        target_id=document_id,
        details={"title": doc.title},
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/search", response_model=SearchOut)
def search(
    q: str = Query(min_length=1, max_length=500),
    user: User = Viewer,
    db: Session = Depends(get_db),
) -> dict:
    """Hybrid search, as the assistant sees it: lets anyone check what it would retrieve."""
    rate_limit.reserve(db, rate_limit.knowledge_searches_per_user(), str(user.id))
    db.commit()
    embedder = knowledge.query_embedder(db)
    try:
        hits = knowledge.search(db, q, embedder=embedder, limit=8)
        mode = "hybrid" if embedder else "keyword_only"
    except AIUnavailable:  # the provider failed embedding the query: keywords still work
        hits = knowledge.search(db, q, embedder=None, limit=8)
        mode = "keyword_only"
    return {
        "query": q,
        "mode": mode,
        "min_similarity": get_settings().rag_min_similarity,
        "hits": [
            {
                "chunk_id": h.chunk.id,
                "document_id": h.document.id,
                "document_title": h.document.title,
                "heading": h.chunk.heading,
                "content": h.chunk.content,
                "score": h.score,
                "similarity": h.similarity,
                "keyword_terms": h.keyword_terms,
            }
            for h in hits
        ],
    }
