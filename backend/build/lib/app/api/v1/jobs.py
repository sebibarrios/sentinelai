import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Admin, CurrentUser
from app.core.errors import NotFound
from app.db.session import get_db
from app.models import Job, User
from app.models.enums import JobStatus, Role
from app.schemas.common import Page, PageParams
from app.schemas.job import JobOut

router = APIRouter(prefix="/jobs", tags=["jobs"])


@router.get("", response_model=Page[JobOut])
def list_jobs(
    status: JobStatus | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    _: User = Admin,
    db: Session = Depends(get_db),
) -> dict:
    params = PageParams(page=page, page_size=page_size)
    query = select(Job)
    if status:
        query = query.where(Job.status == status)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(Job.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).all()
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.get("/{job_id}", response_model=JobOut)
def get_job(job_id: uuid.UUID, user: User = CurrentUser, db: Session = Depends(get_db)) -> Job:
    """Progress of a job you started (admins can see any)."""
    job = db.get(Job, job_id)
    if job is None or (user.role != Role.admin and job.created_by_id != user.id):
        raise NotFound("Job not found")  # don't reveal other users' jobs exist
    return job
