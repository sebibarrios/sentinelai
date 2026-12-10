"""Import every model here so Alembic autogenerate and metadata.create_all see them."""

from app.models.audit import AuditLog
from app.models.incident import Incident, IncidentHistory, IncidentNote
from app.models.job import Job
from app.models.rate_limit import RateLimitHit
from app.models.security import AiAnalysis, Alert, AlertEvent, LogUpload, SecurityEvent
from app.models.user import User

__all__ = [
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
