import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from app.schemas.common import ORMModel
from app.schemas.user import UserBrief


class EvalRunSummary(ORMModel):
    id: uuid.UUID
    dataset: str
    mode: str
    status: str
    source: str
    model: str | None
    embedding_model: str | None
    config: dict[str, Any]
    summary: dict[str, Any] | None
    case_count: int
    completed_count: int
    error: str | None
    triggered_by: UserBrief | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class EvalResultOut(ORMModel):
    case_id: str
    category: str
    question: str
    status: str
    passed: bool
    reasons: list[str]
    metrics: dict[str, Any]
    answer: str
    sources: list[dict[str, Any]]
    checks: dict[str, Any]
    error: str | None


class EvalRunOut(EvalRunSummary):
    results: list[EvalResultOut]


class EvalCaseOut(BaseModel):
    id: str
    category: str
    question: str
    expect: str
    expected_sources: list[dict[str, str]]
    required_facts: list[str]


class EvalDatasetOut(BaseModel):
    label: str
    description: str
    cases: list[EvalCaseOut]
    thresholds: dict[str, float]
