"""Detailed system status for admins. The public /health stays minimal on purpose:
it's reachable without signing in, so it shouldn't describe the internals."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.ai import provider
from app.api.deps import Admin
from app.db.session import get_db
from app.models import User
from app.services import jobs

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/status")
def system_status(_: User = Admin, db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    vector = db.scalar(text("SELECT extversion FROM pg_extension WHERE extname = 'vector'"))
    revision = db.scalar(text("SELECT version_num FROM alembic_version"))
    beat = jobs.worker.last_heartbeat
    return {
        "database": {"status": "ok", "schema_revision": revision, "pgvector": vector},
        "jobs": {
            **jobs.queue_stats(db),
            "worker_running": jobs.worker.alive,
            "worker_last_heartbeat": beat.isoformat() if beat else None,
        },
        "ai": provider.ai_status(),
    }
