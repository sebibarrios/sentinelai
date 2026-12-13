import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from app.models.enums import Confidence, FindingStatus, Severity
from app.schemas.common import ORMModel
from app.schemas.security import EventOut
from app.schemas.user import UserBrief


class TimelineAlert(ORMModel):
    id: uuid.UUID
    rule_id: str
    rule_name: str
    title: str
    severity: Severity
    first_seen: datetime
    last_seen: datetime
    event_count: int


class TimelineEvent(BaseModel):
    event: EventOut
    alert_ids: list[uuid.UUID]
    rule_ids: list[str]


class TimelineOut(BaseModel):
    events: list[TimelineEvent]
    alerts: list[TimelineAlert]
    total: int
    truncated: bool


class EvidenceRef(BaseModel):
    ref: str
    kind: str
    id: str | None
    label: str


class FindingOut(ORMModel):
    id: uuid.UUID
    status: FindingStatus
    title: str
    statement: str
    severity: Severity
    confidence: Confidence
    rationale: str
    techniques: list[str]
    evidence: list[EvidenceRef]
    proposed: dict[str, Any]
    edited: bool
    model: str
    prompt_version: str
    created_at: datetime
    requested_by: UserBrief
    reviewed_by: UserBrief | None
    reviewed_at: datetime | None
    review_note: str | None


class ProposeOut(BaseModel):
    findings: list[FindingOut]
    validation: dict[str, Any]
    cached: bool


class ReviewIn(BaseModel):
    decision: Literal["accept", "reject"]
    title: str | None = Field(None, max_length=200)
    statement: str | None = Field(None, max_length=2000)
    severity: Severity | None = None
    techniques: list[str] | None = Field(None, max_length=20)
    note: str | None = Field(None, max_length=2000)


class VerifiedSource(BaseModel):
    alert_id: uuid.UUID
    rule_id: str
    rule_name: str
    title: str
    severity: Severity


class SuggestedSource(BaseModel):
    finding_id: uuid.UUID
    title: str
    status: FindingStatus
    confidence: Confidence
    rationale: str
    evidence: list[EvidenceRef]


class InvestigationTechnique(BaseModel):
    id: str
    name: str
    tactics: list[str]
    url: str
    basis: Literal["verified", "accepted", "suggested"]
    verified: list[VerifiedSource]
    suggested: list[SuggestedSource]


class ReportIn(BaseModel):
    conclusion: str = Field(min_length=1, max_length=5000)
    remediation: list[str] = Field(default_factory=list, max_length=25)

    @field_validator("remediation")
    @classmethod
    def _steps(cls, steps: list[str]) -> list[str]:
        if any(len(step) > 1000 for step in steps):
            raise ValueError("each remediation step must be at most 1000 characters")
        return steps


class ReportSummary(ORMModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    incident_reference: str
    incident_title: str
    version: int
    content_sha256: str
    created_by: UserBrief
    created_at: datetime


class ReportOut(ReportSummary):
    content: dict[str, Any]


class ReportDraft(BaseModel):
    """What a new version would contain right now, and the last version's analyst text."""

    content: dict[str, Any]
    prefill: dict[str, Any]
