"""AI evaluation runs: anyone signed in can read them; admins start live runs."""

import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.deps import Admin, Viewer
from app.db.session import get_db
from app.evals import dataset as ds
from app.evals import runner
from app.models import User
from app.schemas.evaluation import EvalDatasetOut, EvalRunOut, EvalRunSummary
from app.services import evaluations as svc

router = APIRouter(prefix="/evaluations", tags=["evaluations"])


@router.get("/dataset", response_model=EvalDatasetOut)
def dataset(_: User = Viewer) -> dict:
    eval_set = ds.load()
    return {
        "label": eval_set.label,
        "description": eval_set.description,
        "cases": [
            {
                "id": c.id,
                "category": c.category,
                "question": c.question,
                "expect": c.expect,
                "expected_sources": [s.model_dump() for s in c.expected_sources],
                "required_facts": [f.fact for f in c.required_facts],
            }
            for c in eval_set.cases
        ],
        "thresholds": {
            "recall_at_k": 0.5,
            "facts": runner.FACTS_THRESHOLD,
            "groundedness": runner.GROUNDEDNESS_THRESHOLD,
            "citation_validity": 1.0,
        },
    }


@router.get("/runs", response_model=list[EvalRunSummary])
def list_runs(_: User = Viewer, db: Session = Depends(get_db)):
    return svc.list_runs(db)


@router.get("/runs/{run_id}", response_model=EvalRunOut)
def get_run(run_id: uuid.UUID, _: User = Viewer, db: Session = Depends(get_db)):
    return svc.get_run(db, run_id)


@router.post("/runs", response_model=EvalRunSummary, status_code=202)
def start_run(request: Request, user: User = Admin, db: Session = Depends(get_db)):
    return svc.start_run(db, user, request)
