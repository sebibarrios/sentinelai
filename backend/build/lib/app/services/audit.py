"""Audit log: who did what, when, from where. Entries are added to the caller's session
and committed with the action they describe, so an action and its record succeed or
fail together. For actions that fail (and raise), the caller commits the record first.
"""

import uuid
from datetime import timedelta
from enum import StrEnum
from typing import Any

from fastapi import Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.proxy_auth import client_ip
from app.db.base import utcnow
from app.models import AuditLog, User

# Entries older than this may be deleted by the nightly prune job; the database trigger
# refuses to delete anything newer (see the audit retention migration). Keep in sync.
RETENTION = timedelta(days=365)


class Action(StrEnum):
    login_succeeded = "auth.login_succeeded"
    login_failed = "auth.login_failed"
    login_blocked = "auth.login_blocked"
    logout = "auth.logout"
    registered = "auth.registered"
    password_changed = "user.password_changed"  # noqa: S105 - an action name, not a secret
    password_change_failed = "user.password_change_failed"  # noqa: S105
    role_changed = "user.role_changed"
    deactivated = "user.deactivated"
    reactivated = "user.reactivated"
    upload_ingested = "upload.ingested"
    upload_rejected = "upload.rejected"
    ai_generated = "ai.generated"
    assistant_answered = "ai.assistant_answered"
    knowledge_added = "knowledge.added"
    knowledge_rejected = "knowledge.rejected"
    knowledge_deleted = "knowledge.deleted"
    findings_proposed = "ai.findings_proposed"
    finding_reviewed = "investigation.finding_reviewed"
    report_created = "report.created"
    report_exported = "report.exported"
    eval_started = "ai.evaluation_started"


def record(
    db: Session,
    action: Action,
    *,
    request: Request | None = None,
    actor: User | None = None,
    actor_email: str | None = None,
    target_type: str | None = None,
    target_id: uuid.UUID | str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        action=action.value,
        actor_id=actor.id if actor else None,
        actor_email=(actor.email if actor else actor_email),
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        ip=client_ip(request) if request is not None else None,
        details=details or {},
    )
    db.add(entry)
    return entry


def record_once_per_window(
    db: Session,
    action: Action,
    window: timedelta,
    *,
    request: Request,
    actor_email: str,
) -> AuditLog | None:
    """Record a repeated event (like attempts against a locked account) at most once per
    window per email or client IP, so an attacker hammering the endpoint can't flood
    the log. Returns the new entry, or None if one was already recorded."""
    ip = client_ip(request)
    same_source = AuditLog.actor_email == actor_email
    if ip is not None:
        same_source = or_(same_source, AuditLog.ip == ip)
    already = db.scalar(
        select(AuditLog.id)
        .where(AuditLog.action == action.value, AuditLog.occurred_at >= utcnow() - window)
        .where(same_source)
        .limit(1)
    )
    if already is not None:
        return None
    return record(db, action, request=request, actor_email=actor_email)
