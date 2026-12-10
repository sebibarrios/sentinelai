"""PostgreSQL-backed background jobs.

Why not Redis/Celery: the free hosts have no Redis or separate worker process, the
volume is small, and keeping jobs in the same database means a job and the data it
changes commit together. A worker thread in the API process runs them; moving it to
its own process later only means running `run_worker()` there.

- Claiming uses SELECT ... FOR UPDATE SKIP LOCKED: concurrent workers each get a
  different job and never wait on each other.
- A failed job is retried with exponential backoff until max_attempts.
- While a job runs, its worker refreshes the lock every LOCK_REFRESH_SECONDS, so a
  long job is never mistaken for an abandoned one.
- A job whose worker died mid-run (deploy, crash, the free plan's sleep) is requeued
  once its lock is older than STALE_AFTER, or failed if it has used all its attempts
  (a job that keeps crashing its worker must not loop forever).
"""

import logging
import os
import socket
import threading
import traceback
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.session import SessionLocal
from app.models import Job, User
from app.models.enums import JobStatus

logger = logging.getLogger("sentinelai.jobs")

Handler = Callable[[Session, dict[str, Any]], dict[str, Any] | None]
_HANDLERS: dict[str, Handler] = {}

STALE_AFTER = timedelta(minutes=10)
LOCK_REFRESH_SECONDS = 60.0  # must be well under STALE_AFTER
BACKOFF_BASE = timedelta(seconds=15)
WORKER_ID = f"{socket.gethostname()}:{os.getpid()}"


def handler(kind: str) -> Callable[[Handler], Handler]:
    """Register a function as the handler for a job kind."""

    def register(fn: Handler) -> Handler:
        _HANDLERS[kind] = fn
        return fn

    return register


def enqueue(
    db: Session,
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    user: User | None = None,
    max_attempts: int = 3,
) -> Job:
    """Add a job to the caller's session; it becomes visible when the caller commits."""
    if kind not in _HANDLERS:
        raise ValueError(f"No handler registered for job kind {kind!r}")
    job = Job(
        kind=kind,
        payload=payload or {},
        max_attempts=max_attempts,
        created_by_id=user.id if user else None,
    )
    db.add(job)
    return job


def recover_stale(db: Session) -> int:
    """Handle jobs whose worker stopped mid-run: requeue them, or fail them if they've
    used every attempt. Returns how many were requeued."""
    stale = (Job.status == JobStatus.running, Job.locked_at < utcnow() - STALE_AFTER)
    db.execute(
        update(Job)
        .where(*stale, Job.attempts >= Job.max_attempts)
        .values(
            status=JobStatus.failed,
            locked_at=None,
            locked_by=None,
            finished_at=utcnow(),
            last_error="The worker stopped mid-run on the last attempt.",
        )
    )
    result = db.execute(
        update(Job)
        .where(*stale, Job.attempts < Job.max_attempts)
        .values(
            status=JobStatus.queued,
            locked_at=None,
            locked_by=None,
            last_error="The worker stopped mid-run; retrying.",
        )
    )
    db.commit()
    return result.rowcount


def _keep_lock_fresh(job_id: uuid.UUID, worker: str, done: threading.Event) -> None:
    """Runs beside a job: proves the worker is alive by refreshing the lock."""
    while not done.wait(LOCK_REFRESH_SECONDS):
        try:
            with SessionLocal() as db:
                db.execute(
                    update(Job)
                    .where(Job.id == job_id, Job.locked_by == worker)
                    .where(Job.status == JobStatus.running)
                    .values(locked_at=utcnow())
                )
                db.commit()
        except Exception:
            logger.warning("couldn't refresh the lock on job %s", job_id)


def _claim(db: Session, worker: str) -> Job | None:
    job = db.scalar(
        select(Job)
        .where(Job.status == JobStatus.queued, Job.run_after <= utcnow())
        .order_by(Job.run_after, Job.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if job is None:
        db.rollback()
        return None
    job.status = JobStatus.running
    job.attempts += 1
    job.locked_at = utcnow()
    job.locked_by = worker
    db.commit()  # the claim is durable before the work starts
    return job


def run_one(worker: str = WORKER_ID) -> uuid.UUID | None:
    """Claim and run the next due job. Returns its id, or None if nothing was due."""
    with SessionLocal() as db:
        job = _claim(db, worker)
        if job is None:
            return None
        job_id, kind, payload = job.id, job.kind, dict(job.payload)

    # The handler gets its own session, so a failure inside it can't leave the claim
    # bookkeeping half-written.
    done = threading.Event()
    heartbeat = threading.Thread(target=_keep_lock_fresh, args=(job_id, worker, done), daemon=True)
    heartbeat.start()
    with SessionLocal() as work:
        try:
            fn = _HANDLERS.get(kind)
            if fn is None:
                raise LookupError(f"No handler registered for job kind {kind!r}")
            result = fn(work, payload)
            work.commit()
            error = None
        except Exception as exc:
            work.rollback()
            result = None
            error = f"{type(exc).__name__}: {exc}"[:2000]
            logger.warning("job %s (%s) failed: %s", job_id, kind, error)
            logger.debug("".join(traceback.format_exception(exc)))
    done.set()
    heartbeat.join()

    with SessionLocal() as db:
        job = db.get(Job, job_id)
        job.locked_at = job.locked_by = None
        if error is None:
            job.status = JobStatus.succeeded
            job.result = result or {}
            job.last_error = None
            job.finished_at = utcnow()
        elif job.attempts < job.max_attempts:
            job.status = JobStatus.queued
            job.last_error = error
            job.run_after = utcnow() + BACKOFF_BASE * (2 ** (job.attempts - 1))
        else:
            job.status = JobStatus.failed
            job.last_error = error
            job.finished_at = utcnow()
        db.commit()
    return job_id


def queue_stats(db: Session) -> dict[str, Any]:
    counts = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())
    oldest = db.scalar(select(func.min(Job.run_after)).where(Job.status == JobStatus.queued))
    failed_24h = (
        db.scalar(
            select(func.count())
            .select_from(Job)
            .where(Job.status == JobStatus.failed, Job.finished_at >= utcnow() - timedelta(days=1))
        )
        or 0
    )
    return {
        "queued": counts.get(JobStatus.queued, 0),
        "running": counts.get(JobStatus.running, 0),
        "failed_last_24h": failed_24h,
        "oldest_queued_seconds": (
            max(0, int((utcnow() - oldest).total_seconds())) if oldest else None
        ),
    }


class Worker:
    """Polls for jobs in a daemon thread until stopped."""

    def __init__(self, poll_seconds: float = 2.0):
        self._poll = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_heartbeat = None

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="job-worker", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _loop(self) -> None:
        logger.info("job worker %s started", WORKER_ID)
        while not self._stop.is_set():
            self.last_heartbeat = utcnow()
            try:
                with SessionLocal() as db:
                    recover_stale(db)
                # Drain everything that's due, then sleep.
                while not self._stop.is_set() and run_one() is not None:
                    pass
            except Exception:  # a database blip must not kill the worker
                logger.exception("job worker loop error")
            self._stop.wait(self._poll)


worker = Worker()


# --- Job handlers -------------------------------------------------------------------


@handler("maintenance.prune")
def prune_expired_records(db: Session, payload: dict[str, Any]) -> dict[str, Any]:
    """Delete expired rate-limit counters, finished jobs older than 30 days, and audit
    entries past their retention period."""
    from app.models import AuditLog
    from app.services import audit, rate_limit

    hits = rate_limit.prune(db)
    old_jobs = (
        db.query(Job)
        .filter(
            Job.status.in_([JobStatus.succeeded, JobStatus.failed]),
            Job.finished_at < utcnow() - timedelta(days=30),
        )
        .delete(synchronize_session=False)
    )
    old_audit = db.execute(
        delete(AuditLog).where(AuditLog.occurred_at < utcnow() - audit.RETENTION)
    ).rowcount
    return {
        "rate_limit_hits_deleted": hits,
        "jobs_deleted": old_jobs,
        "audit_logs_deleted": old_audit,
    }
