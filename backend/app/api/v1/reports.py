"""Versioned incident reports and their PDF export."""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.deps import Analyst, Viewer
from app.db.session import get_db
from app.models import User
from app.reports import cache
from app.reports.pdf import render
from app.schemas.common import Page
from app.schemas.investigation import ReportDraft, ReportIn, ReportOut, ReportSummary
from app.services import audit, rate_limit
from app.services import reports as svc
from app.services.audit import Action
from app.services.incidents import get_incident

router = APIRouter(tags=["reports"])
BASE = "/incidents/{incident_id}/reports"


@router.get("/reports", response_model=Page[ReportSummary])
def all_reports(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    _: User = Viewer,
    db: Session = Depends(get_db),
) -> dict:
    items, total = svc.all_reports(db, page=page, page_size=page_size)
    return {"items": items, "page": page, "page_size": page_size, "total": total}


@router.get(BASE, response_model=list[ReportSummary])
def list_reports(incident_id: uuid.UUID, _: User = Viewer, db: Session = Depends(get_db)):
    return svc.list_reports(db, get_incident(db, incident_id))


@router.get(f"{BASE}/draft", response_model=ReportDraft)
def draft_report(incident_id: uuid.UUID, user: User = Analyst, db: Session = Depends(get_db)):
    incident = get_incident(db, incident_id)
    prefill = svc.latest_inputs(db, incident)
    content = svc.build_content(
        db, incident, user, conclusion=prefill["conclusion"], remediation=prefill["remediation"]
    )
    return {"content": content, "prefill": prefill}


@router.post(BASE, response_model=ReportOut, status_code=201)
def create_report(
    incident_id: uuid.UUID,
    body: ReportIn,
    request: Request,
    user: User = Analyst,
    db: Session = Depends(get_db),
):
    incident = get_incident(db, incident_id)
    rate_limit.reserve(db, rate_limit.report_versions_per_user(), str(user.id))
    db.commit()
    report = svc.create_report(
        db, incident, user, conclusion=body.conclusion, remediation=body.remediation
    )
    audit.record(
        db,
        Action.report_created,
        request=request,
        actor=user,
        target_type="incident",
        target_id=incident.id,
        details={"version": report.version, "sha256": report.content_sha256},
    )
    db.commit()
    return report


@router.get(f"{BASE}/{{version}}", response_model=ReportOut)
def get_report(
    incident_id: uuid.UUID, version: int, _: User = Viewer, db: Session = Depends(get_db)
):
    return svc.get_report(db, get_incident(db, incident_id), version)


@router.get(f"{BASE}/{{version}}/pdf")
def export_pdf(
    incident_id: uuid.UUID,
    version: int,
    request: Request,
    user: User = Viewer,
    db: Session = Depends(get_db),
) -> Response:
    report = svc.get_report(db, get_incident(db, incident_id), version)
    rate_limit.reserve(db, rate_limit.report_exports_per_user(), str(user.id))
    db.commit()
    # A saved version never changes, so its PDF is rendered once (keyed by content hash).
    key = f"{report.id}:{report.content_sha256}"
    data = cache.get(key)
    if data is None:
        data = render(report.content, report.content_sha256)
        cache.put(key, data)
    audit.record(
        db,
        Action.report_exported,
        request=request,
        actor=user,
        target_type="incident",
        target_id=report.incident_id,
        details={"version": report.version, "sha256": report.content_sha256},
    )
    db.commit()
    filename = f"{report.incident_reference or 'incident'}-report-v{report.version}.pdf"
    return Response(
        content=data,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )
