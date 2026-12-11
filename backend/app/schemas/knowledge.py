import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class DocumentOut(BaseModel):
    id: uuid.UUID
    title: str
    source: str
    origin: str
    status: str
    error: str | None
    char_count: int
    chunk_count: int
    embedded_chunks: int
    redacted_count: int
    embedding_model: str | None
    created_at: datetime
    updated_at: datetime


class ChunkOut(ORMModel):
    id: int
    position: int
    heading: str
    content: str
    token_count: int
    embedded: bool


class DocumentDetail(DocumentOut):
    chunks: list[ChunkOut]


class SearchHitOut(BaseModel):
    chunk_id: int
    document_id: uuid.UUID
    document_title: str
    heading: str
    content: str
    score: float
    similarity: float | None
    keyword_terms: list[str]


class SearchOut(BaseModel):
    query: str
    mode: str  # hybrid | keyword_only
    min_similarity: float
    hits: list[SearchHitOut]


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    conversation_id: uuid.UUID | None = None
    incident_id: uuid.UUID | None = None


class MessageOut(ORMModel):
    id: uuid.UUID
    role: str
    content: str
    sources: list[dict[str, Any]]
    checks: dict[str, Any]
    model_called: bool
    model: str | None
    prompt_version: str | None
    tokens_in: int | None
    tokens_out: int | None
    latency_ms: int | None
    created_at: datetime


class ConversationOut(ORMModel):
    id: uuid.UUID
    title: str
    incident_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class ConversationDetail(ConversationOut):
    incident_reference: str | None
    incident_title: str | None
    messages: list[MessageOut]


class AskOut(BaseModel):
    conversation: ConversationOut
    message: MessageOut
