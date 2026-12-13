import uuid

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Admin, Analyst, CurrentUser
from app.api.v1.auth import set_session_cookie
from app.core.errors import AppError, NotFound, Unauthorized
from app.core.security import hash_password, verify_password
from app.db.session import get_db
from app.models import User
from app.models.enums import Role
from app.schemas.common import Page, PageParams
from app.schemas.user import (
    AdminUserUpdate,
    PasswordChange,
    ProfileUpdate,
    UserBrief,
    UserOut,
)
from app.services import audit, rate_limit
from app.services.audit import Action

router = APIRouter(prefix="/users", tags=["users"])


@router.patch("/me", response_model=UserOut)
def update_profile(
    data: ProfileUpdate, user: User = CurrentUser, db: Session = Depends(get_db)
) -> User:
    user.full_name = data.full_name.strip()
    db.commit()
    db.refresh(user)
    return user


@router.post("/me/password", status_code=204)
def change_password(
    data: PasswordChange,
    request: Request,
    response: Response,
    user: User = CurrentUser,
    db: Session = Depends(get_db),
) -> None:
    # Same pattern as login: a stolen session must not allow unlimited guesses at the
    # current password (which would also unlock the account's email and password).
    limit = rate_limit.password_change_failures_per_user()
    rate_limit.reserve(db, limit, str(user.id))
    db.commit()
    if not verify_password(data.current_password, user.password_hash):
        audit.record(db, Action.password_change_failed, request=request, actor=user)
        db.commit()
        raise Unauthorized("Current password is incorrect")
    rate_limit.clear(db, limit, str(user.id))
    user.password_hash = hash_password(data.new_password)
    # Sign out every other session (e.g. a stolen cookie), then keep this one signed in.
    user.session_version += 1
    audit.record(db, Action.password_changed, request=request, actor=user)
    db.commit()
    set_session_cookie(response, user)


@router.get("/assignable", response_model=list[UserBrief])
def assignable_users(_: User = Analyst, db: Session = Depends(get_db)) -> list[User]:
    """Analysts and admins who can own incidents (for the assignee picker)."""
    return list(
        db.scalars(
            select(User)
            .where(User.is_active.is_(True), User.role.in_([Role.analyst, Role.admin]))
            .order_by(User.full_name)
        ).all()
    )


@router.get("", response_model=Page[UserOut])
def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    _: User = Admin,
    db: Session = Depends(get_db),
) -> dict:
    params = PageParams(page=page, page_size=page_size)
    total = db.scalar(select(func.count()).select_from(User)) or 0
    items = db.scalars(
        select(User).order_by(User.created_at).offset(params.offset).limit(params.page_size)
    ).all()
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.patch("/{user_id}", response_model=UserOut)
def admin_update_user(
    user_id: uuid.UUID,
    data: AdminUserUpdate,
    request: Request,
    admin: User = Admin,
    db: Session = Depends(get_db),
) -> User:
    target = db.get(User, user_id)
    if target is None:
        raise NotFound("User not found")
    if target.id == admin.id and (data.role not in (None, Role.admin) or data.is_active is False):
        # Prevents the last admin from locking everyone out by accident.
        raise AppError("You cannot demote or deactivate your own account")

    def log(action: Action, details: dict | None = None) -> None:
        audit.record(
            db,
            action,
            request=request,
            actor=admin,
            target_type="user",
            target_id=target.id,
            details={"email": target.email, **(details or {})},
        )

    if data.role is not None and data.role != target.role:
        log(Action.role_changed, {"from": target.role.value, "to": data.role.value})
        target.role = data.role
    if data.is_active is not None and data.is_active != target.is_active:
        if not data.is_active:
            target.session_version += 1  # end their sessions now, not at token expiry
        log(Action.reactivated if data.is_active else Action.deactivated)
        target.is_active = data.is_active
    db.commit()
    db.refresh(target)
    return target
