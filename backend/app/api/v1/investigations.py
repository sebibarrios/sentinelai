"""Investigation workspace: timeline, ATT&CK view and AI findings for one incident."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.ai.client import AIClient
from app.ai.provider import get_ai_client
from app.api.deps import Analyst, Viewer
from app.db.session import get_db
from app.models import User
from app.schemas.investigation import (
    FindingOut,
    InvestigationTechnique,
    ProposeOut,
    ReviewIn,
    TimelineOut,
)
from app.services import audit
from app.services import investigation as svc
from app.services.audit import Action
from app.services.incidents import get_incident

router = APIRouter(prefix="/incidents/{incident_id}", tags=["investigations"])


@router.get("/timeline", response_model=TimelineOut)
def get_timeline(
    incident_id: uuid.UUID,
    limit: int = Query(svc.MAX_TIMELINE_EVENTS, ge=1, le=svc.MAX_TIMELINE_EVENTS),
    _: User = Viewer,
    db: Session = Depends(get_db),
) -> dict:
    return svc.timeline(db, get_incident(db, incident_id), limit=limit)


@router.get("/techniques", response_model=list[InvestigationTechnique])
def get_techniques(
    incident_id: uuid.UUID, _: User = Viewer, db: Session = Depends(get_db)
) -> list[dict]:
    return svc.techniques(db, get_incident(db, incident_id))


@router.get("/findings", response_model=list[FindingOut])
def get_findings(
    incident_id: uuid.UUID,
    include_superseded: bool = False,
    _: User = Viewer,
    db: Session = Depends(get_db),
):
    return svc.list_findings(db, get_incident(db, incident_id), include_superseded)


@router.post("/findings/propose", response_model=ProposeOut)
def propose_findings(
    incident_id: uuid.UUID,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
    client: AIClient | None = Depends(get_ai_client),
) -> dict:
    incident = get_incident(db, incident_id)
    findings, validation, cached = svc.propose_findings(db, incident, user, client)
    if not cached:
        audit.record(
            db,
            Action.findings_proposed,
            request=request,
            actor=user,
            target_type="incident",
            target_id=incident.id,
            details={
                "model": findings[0].model if findings else getattr(client, "model", None),
                "kept": validation.get("kept"),
                "proposed": validation.get("proposed"),
                "techniques_removed": len(validation.get("techniques_removed", [])),
                "evidence_removed": len(validation.get("evidence_removed", [])),
            },
        )
        db.commit()
    return {"findings": findings, "validation": validation, "cached": cached}


@router.post("/findings/{finding_id}/review", response_model=FindingOut)
def review_finding(
    incident_id: uuid.UUID,
    finding_id: uuid.UUID,
    body: ReviewIn,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
):
    incident = get_incident(db, incident_id)
    finding = svc.review_finding(
        db,
        incident,
        svc.get_finding(db, incident, finding_id),
        user,
        decision=body.decision,
        title=body.title,
        statement=body.statement,
        severity=body.severity,
        techniques=body.techniques,
        note=body.note,
    )
    audit.record(
        db,
        Action.finding_reviewed,
        request=request,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        details={
            "finding_id": str(finding.id),
            "decision": body.decision,
            "edited": finding.edited,
        },
    )
    db.commit()
    return finding
