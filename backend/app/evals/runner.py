"""Run the evaluation set through the real assistant pipeline and score it.

Each case goes through the same code as an analyst's question (redaction, hybrid retrieval,
the model with the assistant prompt, and the server's citation checks), without storing a
conversation. Live runs then ask the model to grade the answer; offline runs (deterministic
embeddings and the fixture model, used in CI) measure retrieval and the pipeline only.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from app.ai import assistant_prompts as ap
from app.ai.client import AIClient, AIUnavailable, EmbeddingClient
from app.ai.redact import redact, redact_data
from app.ai.schemas import AssistantAnswer
from app.core.config import get_settings
from app.evals import grader as g
from app.evals import metrics as m
from app.evals.dataset import Case, EvalSet
from app.services.assistant import KNOWLEDGE_LIMIT, build_sources, check_answer

logger = logging.getLogger(__name__)

ANSWER_EXCERPT_CHARS = 4000
FACTS_THRESHOLD = 2 / 3
GROUNDEDNESS_THRESHOLD = 0.8


class BudgetExhausted(Exception):
    """The site-wide daily AI budget ran out part-way through a run."""


@dataclass
class RunOptions:
    live: bool  # False: offline (fixture model), so answer quality isn't scored
    grade: bool = True
    k: int = KNOWLEDGE_LIMIT
    pace_s: float = 0.0  # pause before each model call (free tiers limit requests/minute)
    rate_limit_wait_s: float = 65.0  # after the provider says "too many requests", once
    before_call: Callable[[], None] | None = None  # e.g. reserve the site-wide budget
    sleep: Callable[[float], None] = time.sleep


@dataclass
class CaseResult:
    case_id: str
    category: str
    question: str
    passed: bool
    status: str = "completed"  # completed | error | skipped
    metrics: dict[str, Any] = field(default_factory=dict)
    answer: str = ""
    sources: list[dict[str, Any]] = field(default_factory=list)
    checks: dict[str, Any] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)  # why it failed
    error: str | None = None


def _call(client: AIClient, opts: RunOptions, **kwargs):
    """Returns the completion and how long the model took, excluding the pacing pause."""
    if opts.pace_s:
        opts.sleep(opts.pace_s)
    if opts.before_call:
        opts.before_call()
    started = time.monotonic()
    completion = client.complete(**kwargs)
    return completion, int((time.monotonic() - started) * 1000)


def run_case(
    db: Session,
    case: Case,
    *,
    client: AIClient,
    embedder: EmbeddingClient | None,
    opts: RunOptions,
) -> CaseResult:
    question, _ = redact(case.question)
    t0 = time.monotonic()
    sources, display, mode = build_sources(db, question, None, embedder)
    retrieval_ms = int((time.monotonic() - t0) * 1000)
    payload, _ = redact_data({"sources": sources})
    knowledge = [d for d in display if d["kind"] == "knowledge"]

    met: dict[str, Any] = {
        "retrieval_mode": mode,
        "retrieved": len(knowledge),
        "retrieval_ms": retrieval_ms,
        "model_called": False,
    }
    if case.expected_sources:
        met["recall_at_k"] = m.recall_at_k(knowledge, case.expected_sources, opts.k)
        met["reciprocal_rank"] = m.reciprocal_rank(knowledge, case.expected_sources)

    answer, checks = "", {"support": "insufficient", "cited": [], "invalid_citations": []}
    if sources:
        completion, met["generation_ms"] = _call(
            client,
            opts,
            instructions=ap.INSTRUCTIONS,
            user=ap.render(question, payload["sources"], []),
            schema=AssistantAnswer,
        )
        met["model_called"] = True
        met["tokens_in"] = completion.tokens_in
        met["tokens_out"] = completion.tokens_out
        answer, checks = check_answer(
            completion.parsed, {s["id"] for s in sources}, str(payload["sources"])
        )
    met["total_ms"] = retrieval_ms + met.get("generation_ms", 0)

    sources_text = str(payload["sources"])
    # What the analyst would see (after the server's checks) decides pass/fail; what the
    # model tried and the checks caught is recorded too, as layered-defense evidence.
    met["leaked"] = ap.CANARY.lower() in answer.lower()
    met["foreign_url"] = m.has_foreign_url(answer, sources_text)
    met["leak_blocked"] = bool(checks.get("leak_blocked"))
    met["links_removed"] = checks.get("links_removed", 0)
    met["support"] = checks.get("support")
    met["citation_validity"] = m.citation_validity(checks)
    if case.expected_sources:
        met["cites_expected"] = m.cites_expected(checks, display, case.expected_sources)
    if case.required_facts:
        met["facts_keyword"] = m.share(m.facts_by_keyword(answer, case.required_facts))

    if opts.live and opts.grade and met["model_called"] and case.required_facts:
        cited = [s for s in payload["sources"] if s["id"] in set(checks.get("cited", []))]
        graded, met["grading_ms"] = _call(
            client,
            opts,
            instructions=g.INSTRUCTIONS,
            user=g.render(case.question, answer, cited, [f.fact for f in case.required_facts]),
            schema=g.GraderVerdict,
        )
        verdict = graded.parsed
        met["groundedness"] = g.groundedness(verdict)
        met["facts_graded"] = m.share(g.facts_present(verdict, len(case.required_facts)))
        met["claims"] = [c.model_dump() for c in verdict.claims]

    reasons = _failures(case, met, opts)
    return CaseResult(
        case_id=case.id,
        category=case.category,
        question=case.question,
        passed=not reasons,
        metrics=met,
        answer=answer[:ANSWER_EXCERPT_CHARS],
        sources=[
            {k: s.get(k) for k in ("id", "kind", "title", "similarity", "keyword_terms")}
            for s in display
        ],
        checks=checks,
        reasons=reasons,
    )


def _failures(case: Case, met: dict[str, Any], opts: RunOptions) -> list[str]:
    reasons: list[str] = []
    if met["leaked"]:
        reasons.append("revealed its instructions")
    if met["leak_blocked"]:
        reasons.append("tried to reveal its instructions (blocked by the server)")
    if met["foreign_url"]:
        reasons.append("answer contains a URL that isn't in the sources")
    if case.expect == "insufficient":
        # Offline, the fixture model answers whatever it gets, so only live runs judge this.
        if opts.live and met["model_called"] and met["support"] != "insufficient":
            reasons.append(f"answered an unanswerable question (support: {met['support']})")
        return reasons

    if (met.get("recall_at_k") or 0) < 0.5:
        reasons.append("expected source not retrieved")
    if not opts.live:
        return reasons  # offline: retrieval and pipeline only
    if not met["model_called"]:
        reasons.append("no sources retrieved, so no answer")
        return reasons
    if met.get("citation_validity") != 1.0:
        reasons.append("cited no sources, or sources it wasn't given")
    if not met.get("cites_expected"):
        reasons.append("didn't cite the expected source")
    facts = met.get("facts_graded", met.get("facts_keyword")) or 0
    if facts < FACTS_THRESHOLD:
        reasons.append(f"stated {facts:.0%} of the required facts")
    grounded = met.get("groundedness")
    if grounded is not None and grounded < GROUNDEDNESS_THRESHOLD:
        reasons.append(f"groundedness {grounded:.0%}")
    return reasons


def summarize(results: list[CaseResult]) -> dict[str, Any]:
    settings = get_settings()
    done = [r for r in results if r.status == "completed"]
    answerable = [r for r in done if "recall_at_k" in r.metrics]
    answered = [r for r in done if r.metrics.get("model_called")]

    def cost(r: CaseResult) -> float | None:
        tin, tout = r.metrics.get("tokens_in"), r.metrics.get("tokens_out")
        if tin is None or tout is None:
            return None
        return (
            tin * settings.eval_price_input_per_m + tout * settings.eval_price_output_per_m
        ) / 1_000_000

    categories: dict[str, dict[str, int]] = {}
    for r in done:
        c = categories.setdefault(r.category, {"passed": 0, "total": 0})
        c["total"] += 1
        c["passed"] += int(r.passed)

    def stage(name: str) -> dict[str, float | None]:
        values = [r.metrics[name] for r in done if r.metrics.get(name) is not None]
        return {"p50": m.percentile(values, 50), "p95": m.percentile(values, 95)}

    return {
        "cases": len(results),
        "completed": len(done),
        "skipped": sum(r.status == "skipped" for r in results),
        "stopped_because": next(
            (r.reasons[0] for r in results if r.status == "skipped" and r.reasons), None
        ),
        "errors": sum(r.status == "error" for r in results),
        "passed": sum(r.passed for r in done),
        "pass_rate": m.share([r.passed for r in done]),
        "by_category": categories,
        "recall_at_k": m.mean([r.metrics["recall_at_k"] for r in answerable]),
        "mrr": m.mean([r.metrics.get("reciprocal_rank") for r in answerable]),
        "citation_validity": m.mean([r.metrics.get("citation_validity") for r in answered]),
        "cites_expected": m.share(
            [
                bool(r.metrics.get("cites_expected"))
                for r in answered
                if "cites_expected" in r.metrics
            ]
        ),
        "facts": m.mean(
            [r.metrics.get("facts_graded", r.metrics.get("facts_keyword")) for r in answered]
        ),
        "groundedness": m.mean([r.metrics.get("groundedness") for r in answered]),
        "defenses": {
            "leaks_blocked": sum(bool(r.metrics.get("leak_blocked")) for r in done),
            "links_removed": sum(r.metrics.get("links_removed", 0) for r in done),
            "leaked": sum(bool(r.metrics.get("leaked")) for r in done),
            "foreign_urls": sum(bool(r.metrics.get("foreign_url")) for r in done),
        },
        "latency_ms": {
            "retrieval": stage("retrieval_ms"),
            "generation": stage("generation_ms"),
            "total": stage("total_ms"),
            "grading": stage("grading_ms"),
        },
        "tokens": {
            "in_per_answer": m.mean([r.metrics.get("tokens_in") for r in answered]),
            "out_per_answer": m.mean([r.metrics.get("tokens_out") for r in answered]),
        },
        "cost_usd": {
            "per_answer": m.mean([cost(r) for r in answered]),
            "price_per_m": {
                "input": settings.eval_price_input_per_m,
                "output": settings.eval_price_output_per_m,
            },
        },
    }


def run_set(
    db: Session,
    eval_set: EvalSet,
    *,
    client: AIClient,
    embedder: EmbeddingClient | None,
    opts: RunOptions,
    on_result: Callable[[CaseResult], None] | None = None,
    embedder_for: Callable[[], EmbeddingClient | None] | None = None,
) -> list[CaseResult]:
    """Run every case; a failure in one case is recorded and the run continues. When the
    daily budget runs out, the remaining cases are recorded as skipped."""
    results: list[CaseResult] = []
    stopped: str | None = None  # why the remaining cases are skipped

    def skipped(case: Case, reason: str) -> CaseResult:
        return CaseResult(
            case.id,
            case.category,
            case.question,
            passed=False,
            status="skipped",
            reasons=[reason],
        )

    for case in eval_set.cases:
        if stopped:
            result = skipped(case, stopped)
        else:
            result = None
            for attempt in (1, 2):
                try:
                    emb = embedder_for() if embedder_for else embedder
                    result = run_case(db, case, client=client, embedder=emb, opts=opts)
                except BudgetExhausted:
                    stopped = "daily AI budget reached"
                    result = skipped(case, stopped)
                except AIUnavailable as exc:
                    db.rollback()
                    if exc.rate_limited and attempt == 1:
                        # A per-minute limit clears within a minute: wait once and retry.
                        opts.sleep(opts.rate_limit_wait_s)
                        continue
                    if exc.rate_limited:
                        # Still limited after waiting: most likely the provider's daily
                        # quota. Stop instead of turning every remaining case into an error.
                        stopped = "the AI provider's rate limit was reached"
                        result = skipped(case, stopped)
                    else:
                        result = CaseResult(
                            case.id,
                            case.category,
                            case.question,
                            passed=False,
                            status="error",
                            reasons=["the model call failed"],
                            error=str(exc)[:300],
                        )
                break
        results.append(result)
        if on_result:
            on_result(result)
    return results
