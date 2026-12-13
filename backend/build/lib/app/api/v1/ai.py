import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.ai import provider
from app.ai.client import AIClient
from app.ai.provider import get_ai_client
from app.api.deps import Analyst, Viewer
from app.db.session import get_db
from app.models import User
from app.models.enums import AiKind
from app.schemas.security import AiAnalysisOut
from app.services import ai as svc
from app.services import audit
from app.services.alerts import get_alert, latest_analysis
from app.services.audit import Action
from app.services.incidents import get_incident

router = APIRouter(prefix="/ai", tags=["ai"])


class AiResult(AiAnalysisOut):
    cached: bool


def _audit_generated(db: Session, request: Request, user: User, analysis) -> None:
    """Record each new (billable) model call; cached answers aren't model calls."""
    audit.record(
        db,
        Action.ai_generated,
        request=request,
        actor=user,
        target_type=analysis.target_type,
        target_id=analysis.target_id,
        details={
            "kind": analysis.kind,
            "model": analysis.model,
            "tokens_in": analysis.tokens_in,
            "tokens_out": analysis.tokens_out,
        },
    )
    db.commit()


@router.get("/status")
def ai_status(_: User = Viewer) -> dict:
    """Lets the UI show whether AI features are available, without exposing the key."""
    return provider.ai_status()


@router.post("/alerts/{alert_id}/explain", response_model=AiResult)
def explain_alert(
    alert_id: uuid.UUID,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
    client: AIClient | None = Depends(get_ai_client),
) -> dict:
    analysis, cached = svc.explain_alert(db, get_alert(db, alert_id), user, client)
    if not cached:
        _audit_generated(db, request, user, analysis)
    return {**AiAnalysisOut.model_validate(analysis).model_dump(), "cached": cached}


@router.post("/incidents/{incident_id}/report", response_model=AiResult)
def incident_report(
    incident_id: uuid.UUID,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
    client: AIClient | None = Depends(get_ai_client),
) -> dict:
    analysis, cached = svc.incident_report(db, get_incident(db, incident_id), user, client)
    if not cached:
        _audit_generated(db, request, user, analysis)
    return {**AiAnalysisOut.model_validate(analysis).model_dump(), "cached": cached}


@router.get("/incidents/{incident_id}/report", response_model=AiAnalysisOut | None)
def latest_incident_report(incident_id: uuid.UUID, _: User = Viewer, db: Session = Depends(get_db)):
    get_incident(db, incident_id)  # 404 if missing
    return latest_analysis(db, "incident", incident_id, AiKind.incident_report.value)
