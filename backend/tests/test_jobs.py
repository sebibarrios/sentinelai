"""Background job queue: claiming, retries, crash recovery, concurrency, and the worker."""

import time
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app.db.base import utcnow
from app.db.session import SessionLocal
from app.models import Job, RateLimitHit
from app.models.enums import JobStatus, Role
from app.services import jobs

calls: list[dict] = []


@jobs.handler("test.echo")
def _echo(db, payload):
    calls.append(payload)
    return {"echo": payload.get("value")}


@jobs.handler("test.flaky")
def _flaky(db, payload):
    raise RuntimeError("downstream timeout")


@pytest.fixture(autouse=True)
def _reset_calls():
    calls.clear()


def _enqueue(db, kind, payload=None, **kw) -> Job:
    job = jobs.enqueue(db, kind, payload, **kw)
    db.commit()
    return job


def _fresh(db, job_id) -> Job:
    db.expire_all()
    return db.get(Job, job_id)


def test_a_job_runs_once_and_stores_its_result(db):
    job = _enqueue(db, "test.echo", {"value": 7})
    assert jobs.run_one() == job.id
    assert jobs.run_one() is None  # nothing else is due
    done = _fresh(db, job.id)
    assert done.status == JobStatus.succeeded and done.result == {"echo": 7}
    assert done.attempts == 1 and done.finished_at and done.locked_by is None
    assert calls == [{"value": 7}]


def test_failures_retry_with_backoff_then_give_up(db):
    job = _enqueue(db, "test.flaky", max_attempts=2)
    jobs.run_one()
    retry = _fresh(db, job.id)
    assert retry.status == JobStatus.queued and retry.attempts == 1
    assert "downstream timeout" in retry.last_error
    assert retry.run_after > utcnow() + timedelta(seconds=10)  # backed off
    assert jobs.run_one() is None  # not due yet

    db.execute(text("UPDATE jobs SET run_after = now()"))
    db.commit()
    jobs.run_one()
    failed = _fresh(db, job.id)
    assert failed.status == JobStatus.failed and failed.attempts == 2 and failed.finished_at


def test_unknown_job_kinds_are_refused_at_enqueue(db):
    with pytest.raises(ValueError, match="No handler"):
        jobs.enqueue(db, "does.not.exist")


def test_concurrent_workers_never_claim_the_same_job(db):
    first = _enqueue(db, "test.echo", {"value": 1})
    second = _enqueue(db, "test.echo", {"value": 2})
    # Another worker holds a lock on the first job mid-claim (uncommitted).
    other = SessionLocal()
    try:
        locked = other.scalar(
            select(Job).where(Job.id == first.id).with_for_update(skip_locked=True)
        )
        assert locked is not None
        # This worker skips the locked row instead of waiting or double-running it.
        assert jobs.run_one(worker="w2") == second.id
        assert jobs.run_one(worker="w2") is None
    finally:
        other.rollback()
        other.close()
    assert jobs.run_one(worker="w2") == first.id


def test_jobs_abandoned_by_a_dead_worker_are_requeued(db):
    job = _enqueue(db, "test.echo", {"value": 3})
    db.execute(
        text(
            "UPDATE jobs SET status = 'running', attempts = 1, locked_by = 'dead-worker', "
            "locked_at = now() - interval '11 minutes'"
        )
    )
    db.commit()
    assert jobs.recover_stale(db) == 1
    assert jobs.run_one() == job.id
    assert _fresh(db, job.id).status == JobStatus.succeeded

    # A job that's merely slow (lock still fresh) is left alone.
    slow = _enqueue(db, "test.echo")
    db.execute(
        text("UPDATE jobs SET status = 'running', locked_at = now() WHERE id = :id"),
        {"id": slow.id},
    )
    db.commit()
    assert jobs.recover_stale(db) == 0


def test_prune_job_removes_expired_records(db):
    db.add_all(
        [
            RateLimitHit(scope="login_fail", key="old", created_at=utcnow() - timedelta(days=2)),
            RateLimitHit(scope="login_fail", key="new"),
        ]
    )
    db.commit()
    job = _enqueue(db, "maintenance.prune")
    jobs.run_one()
    assert _fresh(db, job.id).result == {
        "rate_limit_hits_deleted": 1,
        "jobs_deleted": 0,
        "audit_logs_deleted": 0,
    }
    assert [h.key for h in db.scalars(select(RateLimitHit)).all()] == ["new"]


def test_the_worker_thread_runs_queued_jobs(db):
    worker = jobs.Worker(poll_seconds=0.05)
    worker.start()
    try:
        job = _enqueue(db, "test.echo", {"value": "bg"})
        deadline = time.monotonic() + 10
        while _fresh(db, job.id).status != JobStatus.succeeded:
            assert time.monotonic() < deadline, "worker did not run the job"
            time.sleep(0.05)
        assert worker.alive and worker.last_heartbeat
    finally:
        worker.stop()
    assert not worker.alive


def test_job_status_is_visible_to_its_creator_and_admins_only(client, make_user, login, db):
    owner = make_user("owner@example.com", Role.analyst)
    make_user("other@example.com", Role.analyst)
    make_user("admin@example.com", Role.admin)
    job = _enqueue(db, "test.echo", user=owner)

    login("other@example.com")
    assert client.get(f"/api/v1/jobs/{job.id}").status_code == 404
    assert client.get("/api/v1/jobs").status_code == 403
    client.post("/api/v1/auth/logout")

    login("owner@example.com")
    assert client.get(f"/api/v1/jobs/{job.id}").json()["status"] == "queued"
    client.post("/api/v1/auth/logout")

    login("admin@example.com")
    listed = client.get("/api/v1/jobs", params={"status": "queued"}).json()
    assert [j["id"] for j in listed["items"]] == [str(job.id)]


def test_system_status_is_admin_only_and_reports_each_component(client, make_user, login, db):
    make_user("analyst@example.com", Role.analyst)
    make_user("admin@example.com", Role.admin)
    _enqueue(db, "test.echo")
    login("analyst@example.com")
    assert client.get("/api/v1/system/status").status_code == 403
    client.post("/api/v1/auth/logout")

    login("admin@example.com")
    status = client.get("/api/v1/system/status").json()
    assert status["database"]["status"] == "ok"
    assert status["database"]["pgvector"]  # extension version
    assert status["database"]["schema_revision"]
    assert status["jobs"]["queued"] == 1 and status["jobs"]["worker_running"] is False
    assert status["ai"]["enabled"] is False  # no key in tests


def test_every_response_carries_a_request_id(client):
    first = client.get("/api/v1/health")
    assert len(first.headers["x-request-id"]) == 32
    echoed = client.get("/api/v1/health", headers={"X-Request-ID": "trace-abc.123"})
    assert echoed.headers["x-request-id"] == "trace-abc.123"
    # Header injection attempts are replaced, not echoed.
    unsafe = client.get("/api/v1/health", headers={"X-Request-ID": "x" * 65})
    assert unsafe.headers["x-request-id"] != "x" * 65


def test_logs_are_json_lines_tagged_with_the_request_id(client):
    import io
    import json
    import logging

    from app.core.logging import JsonFormatter

    buffer = io.StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setFormatter(JsonFormatter())
    access = logging.getLogger("sentinelai.access")
    previous = access.level
    access.addHandler(handler)
    access.setLevel(logging.INFO)
    try:
        client.get("/api/v1/health?q=secret-search", headers={"X-Request-ID": "req-1"})
    finally:
        access.removeHandler(handler)
        access.setLevel(previous)
    line = json.loads(buffer.getvalue().strip().splitlines()[-1])
    assert line["request_id"] == "req-1" and line["path"] == "/api/v1/health"
    assert line["status"] == 200 and line["duration_ms"] >= 0
    assert "secret-search" not in json.dumps(line)  # query strings aren't logged
