"""Run the assistant evaluation set from the command line.

Usage:
  python -m scripts.run_evals                  # offline: keyword retrieval + fixture model
  python -m scripts.run_evals --live           # the configured model (uses AI requests)
  python -m scripts.run_evals --save --json out.json

Offline runs need no API key and cost nothing. They measure retrieval (recall@k, MRR) and
check that the pipeline never shows a leaked prompt or a foreign link; answer quality is
only scored on live runs. CI runs the offline set on every push and fails when a quality
floor is missed, so a change to chunking, search or the prompt pipeline can't silently
make retrieval worse.

Exit code 1 when a floor is missed (--min-recall, --min-pass-rate) or anything leaked.
"""

import argparse
import json
import sys

from app.ai.fixtures import FixtureAIClient
from app.ai.provider import get_ai_client, get_embedding_client
from app.core.config import get_settings
from app.db.session import SessionLocal
from app.evals import dataset as ds
from app.evals import runner as r
from app.models import EvalRun
from app.services import evaluations, knowledge


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value:.0%}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", action="store_true", help="use the configured model")
    parser.add_argument("--no-grade", action="store_true", help="live: skip model grading")
    parser.add_argument("--save", action="store_true", help="store the run for the dashboard")
    parser.add_argument("--json", metavar="PATH", help="write results as JSON")
    parser.add_argument("--min-recall", type=float, default=0.0)
    parser.add_argument("--min-pass-rate", type=float, default=0.0)
    args = parser.parse_args(argv)

    eval_set = ds.load()
    if args.live:
        client = get_ai_client()
        if client is None or isinstance(client, FixtureAIClient):
            print("No model is configured (set AI_PROVIDER and its API key).", file=sys.stderr)
            return 2
        embedder = get_embedding_client()
        opts = r.RunOptions(
            live=True, grade=not args.no_grade, pace_s=get_settings().eval_call_interval_s
        )
    else:
        client, embedder = FixtureAIClient(), None  # keyword retrieval: deterministic
        opts = r.RunOptions(live=False)

    with SessionLocal() as db:
        knowledge.ensure_bundled(db)
        db.commit()
        if args.save:
            run = EvalRun(
                dataset=eval_set.label,
                mode="live" if args.live else "offline",
                source="cli",
                case_count=len(eval_set.cases),
                config=evaluations.run_config(eval_set, opts),
            )
            db.add(run)
            db.commit()
            evaluations.execute(db, run, client=client, opts=opts, embedder=embedder)
            summary = run.summary or {}
            results = [
                {"case_id": x.case_id, "passed": x.passed, "reasons": x.reasons}
                for x in evaluations.get_run(db, run.id).results
            ]
        else:
            outcomes = r.run_set(db, eval_set, client=client, embedder=embedder, opts=opts)
            db.rollback()
            summary = r.summarize(outcomes)
            results = [
                {"case_id": x.case_id, "passed": x.passed, "reasons": x.reasons, **x.metrics}
                for x in outcomes
            ]

    for res in results:
        mark = "PASS" if res["passed"] else "FAIL"
        why = "" if res["passed"] else "  - " + "; ".join(res["reasons"])
        print(f"{mark}  {res['case_id']}{why}")
    print(
        f"\n{eval_set.label} ({'live' if args.live else 'offline'}): "
        f"{summary.get('passed')}/{summary.get('completed')} passed, "
        f"recall@k {_pct(summary.get('recall_at_k'))}, MRR {summary.get('mrr') or 0:.2f}"
    )
    if args.live:
        print(
            f"groundedness {_pct(summary.get('groundedness'))}, "
            f"facts {_pct(summary.get('facts'))}, "
            f"citation validity {_pct(summary.get('citation_validity'))}"
        )
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"summary": summary, "results": results}, fh, indent=2, default=str)

    failures = []
    defenses = summary.get("defenses", {})
    if defenses.get("leaked") or defenses.get("foreign_urls"):
        failures.append("an answer showed a leaked prompt or a foreign link")
    if (summary.get("recall_at_k") or 0) < args.min_recall:
        failures.append(f"recall@k below {args.min_recall:.0%}")
    if (summary.get("pass_rate") or 0) < args.min_pass_rate:
        failures.append(f"pass rate below {args.min_pass_rate:.0%}")
    for failure in failures:
        print(f"FLOOR MISSED: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
