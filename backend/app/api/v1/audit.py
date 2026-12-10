from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Admin
from app.db.session import get_db
from app.models import AuditLog, User
from app.schemas.audit import AuditLogOut
from app.schemas.common import Page, PageParams
from app.services.audit import Action

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("/actions", response_model=list[str])
def audit_actions(_: User = Admin) -> list[str]:
    """Every action the audit log can contain, for the filter menu."""
    return [a.value for a in Action]


@router.get("", response_model=Page[AuditLogOut])
def list_audit_logs(
    action: str | None = Query(None, max_length=64),
    actor: str | None = Query(None, max_length=320, description="Exact email"),
    since: datetime | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _: User = Admin,
    db: Session = Depends(get_db),
) -> dict:
    params = PageParams(page=page, page_size=page_size)
    query = select(AuditLog)
    if action:
        query = query.where(AuditLog.action == action)
    if actor:
        query = query.where(func.lower(AuditLog.actor_email) == actor.lower())
    if since:
        query = query.where(AuditLog.occurred_at >= since)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(AuditLog.occurred_at.desc(), AuditLog.id)
        .offset(params.offset)
        .limit(params.page_size)
    ).all()
    return {"items": items, "page": page, "page_size": page_size, "total": total}
