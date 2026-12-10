"""Regression tests for problems found in the Phase 2 recheck."""

import threading
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError

from app.core.config import get_settings
from app.models import AuditLog, Job
from app.models.enums import JobStatus, Role
from app.services import jobs


def _count(db, action: str) -> int:
    db.expire_all()
    return db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == action))


def test_hammering_a_locked_account_cannot_flood_the_audit_log(client, make_user, db, monkeypatch):
    make_user("pat@example.com", Role.analyst)
    monkeypatch.setattr(get_settings(), "login_max_failures_per_account", 2)
    for _ in range(2):
        client.post("/api/v1/auth/login", json={"email": "pat@example.com", "password": "nope-1"})
    for _ in range(40):
        r = client.post("/api/v1/auth/login", json={"email": "pat@example.com", "password": "x"})
        assert r.status_code == 429
    # The lockout is recorded, once per lockout window, not once per request.
    assert _count(db, "auth.login_blocked") == 1
    assert _count(db, "auth.login_failed") == 2


def test_old_audit_entries_can_be_pruned_but_recent_ones_still_cannot_be_deleted(
    analyst_client, db
):
    db.execute(
        text(
            "INSERT INTO audit_logs (id, occurred_at, action, details) VALUES "
            "(gen_random_uuid(), now() - interval '400 days', 'auth.logout', '{}')"
        )
    )
    db.commit()
    job = jobs.enqueue(db, "maintenance.prune")
    db.commit()
    jobs.run_one()
    db.expire_all()
    assert db.get(Job, job.id).result["audit_logs_deleted"] == 1
    assert _count(db, "auth.login_succeeded") == 1  # recent entry kept
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text("DELETE FROM audit_logs"))
    db.rollback()


def test_a_job_that_keeps_killing_its_worker_is_failed_not_requeued_forever(db):
    @jobs.handler("test.noop")
    def _noop(db, payload):
        return {}

    job = jobs.enqueue(db, "test.noop", max_attempts=2)
    db.commit()
    db.execute(
        text(
            "UPDATE jobs SET status = 'running', attempts = 2, locked_by = 'dead', "
            "locked_at = now() - interval '11 minutes'"
        )
    )
    db.commit()
    jobs.recover_stale(db)
    db.expire_all()
    stuck = db.get(Job, job.id)
    assert stuck.status == JobStatus.failed and stuck.finished_at
    assert "worker stopped" in stuck.last_error


def test_a_long_running_job_keeps_its_lock_and_is_not_run_twice(db, monkeypatch):
    monkeypatch.setattr(jobs, "STALE_AFTER", timedelta(seconds=1))
    monkeypatch.setattr(jobs, "LOCK_REFRESH_SECONDS", 0.2)
    runs: list[int] = []

    @jobs.handler("test.slow")
    def _slow(db, payload):
        runs.append(1)
        time.sleep(2.5)  # well past STALE_AFTER
        return {}

    job = jobs.enqueue(db, "test.slow")
    db.commit()
    worker = threading.Thread(target=jobs.run_one, args=("w1",))
    worker.start()
    time.sleep(1.6)
    with jobs.SessionLocal() as other:
        assert jobs.recover_stale(other) == 0  # the lock is fresh, so it's not "abandoned"
    assert jobs.run_one("w2") is None  # and a second worker can't take it
    worker.join()
    db.expire_all()
    assert db.get(Job, job.id).status == JobStatus.succeeded and runs == [1]


def test_the_api_still_starts_if_the_database_is_down_at_startup(monkeypatch):
    from app import main

    def unreachable():
        raise ConnectionError("database unreachable")

    monkeypatch.setattr(get_settings(), "jobs_worker_enabled", True)
    monkeypatch.setattr(main, "SessionLocal", unreachable)
    started = []
    monkeypatch.setattr(jobs.worker, "start", lambda: started.append(True))
    monkeypatch.setattr(jobs.worker, "stop", lambda timeout=10.0: None)
    with TestClient(main.create_app()) as c:
        assert c.get("/api/v1/health").status_code in (200, 503)
    assert started == [True]  # the worker still starts and will pick up work later
