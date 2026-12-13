"""Phase 5: AI findings that analysts review, and versioned incident reports."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    ARRAY,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKey, utcnow
from app.models.enums import Confidence, FindingStatus, Severity
from app.models.user import User


class AiFinding(UUIDPrimaryKey, Base):
    """A conclusion the AI proposed about an investigation. It only becomes official when
    an analyst accepts it; the proposal as the model wrote it is kept for comparison."""

    __tablename__ = "ai_findings"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    status: Mapped[FindingStatus] = mapped_column(
        Enum(FindingStatus, name="finding_status"),
        default=FindingStatus.proposed,
        nullable=False,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[Severity] = mapped_column(Enum(Severity, name="severity"), nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        Enum(Confidence, name="finding_confidence"), nullable=False
    )
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # ATT&CK IDs, each checked against the bundled dataset before it's stored.
    techniques: Mapped[list[str]] = mapped_column(
        ARRAY(String(16)), default=list, server_default="{}", nullable=False
    )
    # The evidence the model cited, resolved to stored records:
    # [{"ref": "E2926", "kind": "event", "id": "2926", "label": "..."}]
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    # What the model proposed, before any analyst edits.
    proposed: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    edited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # The stored AI analysis (model call) that proposed it.
    analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("ai_analyses.id", ondelete="SET NULL"), index=True
    )
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    prompt_version: Mapped[str] = mapped_column(String(40), nullable=False)
    requested_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)

    requested_by: Mapped[User] = relationship(foreign_keys=[requested_by_id], lazy="joined")
    reviewed_by: Mapped[User | None] = relationship(foreign_keys=[reviewed_by_id], lazy="joined")


class ReportVersion(UUIDPrimaryKey, Base):
    """One saved version of an investigation's report. The PDF is always rendered from a
    stored version, so it matches exactly what was reviewed."""

    __tablename__ = "incident_reports"
    __table_args__ = (UniqueConstraint("incident_id", "version", name="uq_report_version"),)

    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )

    created_by: Mapped[User] = relationship(lazy="joined")

    # As they were when this version was saved (a report is a snapshot).
    @property
    def incident_reference(self) -> str:
        return str(self.content.get("incident", {}).get("reference", ""))

    @property
    def incident_title(self) -> str:
        return str(self.content.get("incident", {}).get("title", ""))
