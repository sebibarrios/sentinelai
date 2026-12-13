"""Evaluation runs: start one (admins, as a background job), run it, and read results.

A live run sends every question to the configured model, then asks the model to grade the
answer, so it costs about two requests per question. It is paced for the free tier,
counts against the same site-wide daily AI budget as everything else, and only one run
can be in progress at a time.
"""

import logging
import os
import uuid
from datetime import timedelta
from typing import Any

from fastapi import Request
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session, selectinload

from app.ai import assistant_prompts as ap
from app.ai.client import AIClient, EmbeddingClient
from app.ai.fixtures import FixtureAIClient
from app.ai.provider import get_ai_client, get_embedding_client
from app.core.config import get_settings
from app.core.errors import Conflict, NotFound, ServiceUnavailable, TooManyRequests
from app.db.base import utcnow
from app.evals import dataset as ds
from app.evals import grader
from app.evals import runner as r
from app.models import EvalResult, EvalRun, Job, User
from app.models.enums import JobStatus
from app.services import audit, jobs, knowledge, rate_limit
from app.services.audit import Action

logger = logging.getLogger(__name__)

ACTIVE = ("queued", "running")
STUCK_AFTER = timedelta(hours=1)  # a run's job died without finishing it


def run_config(eval_set: ds.EvalSet, opts: r.RunOptions) -> dict[str, Any]:
    settings = get_settings()
    return {
        "dataset": eval_set.label,
        "assistant_prompt": ap.ASSISTANT_PROMPT_VERSION,
        "grader_prompt": grader.GRADER_PROMPT_VERSION if opts.live and opts.grade else None,
        "k": opts.k,
        "min_similarity": settings.rag_min_similarity,
        "provider": settings.ai_provider if opts.live else "fixtures",
        "call_interval_s": opts.pace_s,
        "price_per_m": {
            "input": settings.eval_price_input_per_m,
            "output": settings.eval_price_output_per_m,
        },
        "commit": (os.environ.get("RENDER_GIT_COMMIT") or os.environ.get("GIT_COMMIT", ""))[:12]
        or None,
    }


def _fail_stuck_runs(db: Session) -> None:
    """A run whose job ended without finishing it (the server restarted mid-run, e.g. for
    a deploy, and the job queue gave up on the job) is failed at once, so it doesn't block
    new runs; one left active for over an hour is failed too, whatever happened."""
    job_ended = (
        select(Job.id)
        .where(
            Job.id == EvalRun.job_id,
            Job.status.in_([JobStatus.failed, JobStatus.succeeded]),
        )
        .exists()
    )
    db.execute(
        update(EvalRun)
        .where(
            EvalRun.status.in_(ACTIVE),
            or_(EvalRun.created_at < utcnow() - STUCK_AFTER, job_ended),
        )
        .values(status="failed", error="The run stopped before finishing.", finished_at=utcnow())
        .execution_options(synchronize_session=False)
    )


def _options(client: AIClient, before_call=None) -> r.RunOptions:
    """Live against a real model; offline (no pacing, no grading) on the fixture model,
    which is what the demo and the browser tests use when no API key is set."""
    if isinstance(client, FixtureAIClient):
        return r.RunOptions(live=False)
    return r.RunOptions(
        live=True, pace_s=get_settings().eval_call_interval_s, before_call=before_call
    )


def start_run(db: Session, user: User, request: Request | None = None) -> EvalRun:
    client = get_ai_client()
    if client is None:
        raise ServiceUnavailable("AI is turned off, so there is no model to evaluate.")
    _fail_stuck_runs(db)
    if db.scalar(select(EvalRun.id).where(EvalRun.status.in_(ACTIVE)).limit(1)):
        raise Conflict("An evaluation is already running. Wait for it to finish.")
    rate_limit.reserve(db, rate_limit.eval_runs_per_day(), "all")

    eval_set = ds.load()
    opts = _options(client)
    run = EvalRun(
        dataset=eval_set.label,
        mode="live" if opts.live else "offline",
        source="app",
        case_count=len(eval_set.cases),
        config=run_config(eval_set, opts),
        triggered_by_id=user.id,
    )
    db.add(run)
    db.flush()
    job = jobs.enqueue(db, "evals.run", {"run_id": str(run.id)}, user=user, max_attempts=1)
    db.flush()
    run.job_id = job.id
    audit.record(
        db,
        Action.eval_started,
        request=request,
        actor=user,
        target_type="eval_run",
        target_id=run.id,
        details={"dataset": run.dataset, "cases": run.case_count},
    )
    db.commit()
    return run


def _save(db: Session, run: EvalRun, position: int, res: r.CaseResult) -> None:
    db.add(
        EvalResult(
            run_id=run.id,
            position=position,
            case_id=res.case_id,
            category=res.category,
            question=res.question,
            status=res.status,
            passed=res.passed,
            reasons=res.reasons,
            metrics=res.metrics,
            answer=res.answer,
            sources=res.sources,
            checks=res.checks,
            error=res.error,
        )
    )
    run.completed_count = position + 1
    db.commit()  # results appear on the dashboard as they finish


def execute(
    db: Session,
    run: EvalRun,
    *,
    client: AIClient,
    opts: r.RunOptions,
    embedder: EmbeddingClient | None = None,
    per_case_embedder: bool = False,
) -> EvalRun:
    """Run every case for an existing EvalRun row, saving each result as it finishes."""
    eval_set = ds.load(run.dataset)
    run.status = "running"
    run.started_at = utcnow()
    run.model = getattr(client, "model", None)
    run.embedding_model = getattr(embedder, "model", None) if embedder else None
    db.commit()

    results: list[r.CaseResult] = []

    def save(res: r.CaseResult) -> None:
        _save(db, run, len(results), res)
        results.append(res)

    # A question embedding counts against the daily embedding budget, as an analyst's
    # question does; when it's used up, search falls back to keywords for that case.
    embedder_for = (lambda: knowledge.query_embedder(db)) if per_case_embedder else None
    try:
        r.run_set(
            db,
            eval_set,
            client=client,
            embedder=embedder,
            embedder_for=embedder_for,
            opts=opts,
            on_result=save,
        )
        run.summary = r.summarize(results)
        run.status = "completed"
    except Exception as exc:
        db.rollback()
        run.status = "failed"
        run.error = f"{type(exc).__name__}: {exc}"[:500]
        run.summary = r.summarize(results) if results else None
        logger.warning("evaluation run %s failed: %s", run.id, run.error)
    run.finished_at = utcnow()
    db.commit()
    return run


@jobs.handler("evals.run")
def run_job(db: Session, payload: dict) -> dict:
    run = db.get(EvalRun, uuid.UUID(payload["run_id"]))
    if run is None or run.status not in ACTIVE:
        return {"skipped": "run not found or already finished"}
    client = get_ai_client()
    if client is None:
        run.status, run.error, run.finished_at = "failed", "AI is turned off.", utcnow()
        return {"failed": run.error}

    def reserve_budget() -> None:
        try:
            rate_limit.reserve(db, rate_limit.ai_requests_site_wide(), "all")
        except TooManyRequests as exc:
            db.rollback()
            raise r.BudgetExhausted from exc
        db.commit()

    opts = _options(client, before_call=reserve_budget)
    # Offline runs use keyword retrieval, as in CI, so their numbers are comparable.
    embedder = get_embedding_client() if opts.live else None
    execute(db, run, client=client, opts=opts, embedder=embedder, per_case_embedder=opts.live)
    return {"status": run.status, "passed": (run.summary or {}).get("passed")}


# --- reading -------------------------------------------------------------------------


def list_runs(db: Session, limit: int = 50) -> list[EvalRun]:
    _fail_stuck_runs(db)
    db.commit()
    return list(db.scalars(select(EvalRun).order_by(EvalRun.created_at.desc()).limit(limit)))


def get_run(db: Session, run_id: uuid.UUID) -> EvalRun:
    run = db.scalar(
        select(EvalRun).options(selectinload(EvalRun.results)).where(EvalRun.id == run_id)
    )
    if run is None:
        raise NotFound("Evaluation run not found.")
    return run
