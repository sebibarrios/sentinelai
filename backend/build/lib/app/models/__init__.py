"""Import every model here so Alembic autogenerate and metadata.create_all see them."""

from app.models.audit import AuditLog
from app.models.evaluation import EvalResult, EvalRun
from app.models.incident import Incident, IncidentHistory, IncidentNote
from app.models.investigation import AiFinding, ReportVersion
from app.models.job import Job
from app.models.knowledge import (
    AssistantConversation,
    AssistantMessage,
    DocumentChunk,
    KnowledgeDocument,
)
from app.models.rate_limit import RateLimitHit
from app.models.security import AiAnalysis, Alert, AlertEvent, LogUpload, SecurityEvent
from app.models.user import User

__all__ = [
    "EvalResult",
    "EvalRun",
    "AiFinding",
    "ReportVersion",
    "AssistantConversation",
    "AssistantMessage",
    "DocumentChunk",
    "KnowledgeDocument",
    "AuditLog",
    "AiAnalysis",
    "Alert",
    "AlertEvent",
    "Incident",
    "IncidentHistory",
    "IncidentNote",
    "Job",
    "LogUpload",
    "RateLimitHit",
    "SecurityEvent",
    "User",
]
