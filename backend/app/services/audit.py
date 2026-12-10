"""Audit log: who did what, when, from where. Entries are added to the caller's session
and committed with the action they describe, so an action and its record succeed or
fail together. For actions that fail (and raise), the caller commits the record first.
"""

import uuid
from enum import StrEnum
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.proxy_auth import client_ip
from app.models import AuditLog, User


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
