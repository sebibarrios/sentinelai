"""Versioned incident reports.

A report is a frozen snapshot of an investigation, in three separate parts:
- verified: alerts, the evidence timeline, rule-mapped ATT&CK techniques and the accounts,
  hosts and addresses involved, all straight from detection and log data;
- ai: only findings an analyst accepted, each labeled with the model and who accepted it;
- analyst: the analyst's conclusion and remediation steps.

Building it makes no model call. Each saved version is immutable and hashed, and the PDF is
rendered from the stored version, so the document always matches what was reviewed. Secrets
in log evidence (passwords in command lines and so on) are masked, since a report leaves
the app.
"""

import hashlib
import json
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import attack
from app.ai.redact import redact_data
from app.core.errors import NotFound
from app.db.base import utcnow
from app.models import Incident, User
from app.models.enums import FindingStatus, HistoryAction
from app.models.investigation import AiFinding, ReportVersion
from app.services import incidents as incident_svc
from app.services import investigation

REPORT_FORMAT = 1
# Caps keep the largest possible report small enough to render in seconds on a small
# server (PDF rendering is pure Python). Clipped text says so; the app keeps the full text.
TIMELINE_EVENTS = 100
MAX_NOTES = 20
NOTE_CHARS = 3000
DESCRIPTION_CHARS = 5000
MAX_FINDINGS = 25
MAX_ENTITIES = 25
COMMAND_CHARS = 400
TRUNCATED = " … [truncated in this report; the investigation has the full text]"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit].rstrip() + TRUNCATED


def _iso(dt) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _event_row(item: dict[str, Any]) -> dict[str, Any]:
    e = item["event"]
    row = {
        "time": _iso(e.occurred_at),
        "category": e.category.value,
        "action": e.action,
        "outcome": e.outcome.value,
        "username": e.username,
        "src_ip": str(e.src_ip) if e.src_ip else None,
        "dst_ip": str(e.dst_ip) if e.dst_ip else None,
        "dst_port": e.dst_port,
        "host": e.host,
        "process_name": e.process_name,
        "parent_process": e.parent_process,
        "command_line": (e.command_line or "")[:COMMAND_CHARS] or None,
        "service_name": e.service_name,
        "query_name": e.query_name,
        "rules": item["rule_ids"],
    }
    return {k: v for k, v in row.items() if v not in (None, "", [])}


def _entities(events: list[dict[str, Any]]) -> dict[str, list[str]]:
    found: dict[str, dict[str, None]] = {
        "accounts": {},
        "hosts": {},
        "source_ips": {},
        "destinations": {},
        "domains": {},
    }
    for item in events:
        e = item["event"]
        if e.username:
            found["accounts"][e.username] = None
        if e.host:
            found["hosts"][e.host] = None
        if e.src_ip:
            found["source_ips"][str(e.src_ip)] = None
        if e.dst_ip:
            port = f":{e.dst_port}" if e.dst_port else ""
            found["destinations"][f"{e.dst_ip}{port}"] = None
        if e.query_name:
            found["domains"][e.query_name] = None
    return {k: list(v)[:MAX_ENTITIES] for k, v in found.items()}


def build_content(
    db: Session,
    incident: Incident,
    user: User,
    *,
    conclusion: str,
    remediation: list[str],
) -> dict[str, Any]:
    tl = investigation.timeline(db, incident)
    alerts = tl["alerts"]
    verified_techniques = [
        {
            "id": t["id"],
            "name": t["name"],
            "tactics": t["tactics"],
            "rules": sorted({v["rule_id"] for v in t["verified"]}),
        }
        for t in investigation.techniques(db, incident)
        if t["verified"]
    ]
    verified_ids = {t["id"] for t in verified_techniques}

    findings = list(
        db.scalars(
            select(AiFinding)
            .where(
                AiFinding.incident_id == incident.id,
                AiFinding.status == FindingStatus.accepted,
            )
            .order_by(AiFinding.created_at, AiFinding.id)
            .limit(MAX_FINDINGS)
        )
    )
    pending = db.scalar(
        select(func.count())
        .select_from(AiFinding)
        .where(AiFinding.incident_id == incident.id, AiFinding.status == FindingStatus.proposed)
    )
    ai_techniques: dict[str, dict[str, Any]] = {}
    for f in findings:
        for tid in f.techniques:
            if tid in verified_ids or not attack.exists(tid):
                continue
            t = attack.technique(tid)
            ai_techniques.setdefault(
                tid, {"id": t.id, "name": t.name, "tactics": list(t.tactics), "findings": []}
            )["findings"].append(f.title)

    verified = {
        "alerts": [
            {
                "rule_id": a.rule_id,
                "rule_name": a.rule_name,
                "title": a.title,
                "severity": a.severity.value,
                "first_seen": _iso(a.first_seen),
                "last_seen": _iso(a.last_seen),
                "event_count": a.event_count,
            }
            for a in alerts
        ],
        "timeline": [_event_row(i) for i in tl["events"][:TIMELINE_EVENTS]],
        "timeline_total": tl["total"],
        "techniques": verified_techniques,
        "entities": _entities(tl["events"]),
    }
    notes = [
        {
            "time": _iso(n.created_at),
            "author": n.author.full_name,
            "body": _clip(n.body, NOTE_CHARS),
        }
        for n in incident.notes[-MAX_NOTES:]
    ]
    content: dict[str, Any] = {
        "format": REPORT_FORMAT,
        "incident": {
            "id": str(incident.id),
            "reference": incident.reference,
            "title": incident.title,
            "severity": incident.severity.value,
            "status": incident.status.value,
            "opened_at": _iso(incident.created_at),
            "closed_at": _iso(incident.closed_at),
            "assignee": incident.assignee.full_name if incident.assignee else None,
            "description": _clip(incident.description, DESCRIPTION_CHARS),
        },
        "generated": {"at": _iso(utcnow()), "by": user.full_name, "by_email": user.email},
        "verified": verified,
        "ai": {
            "findings": [
                {
                    "title": f.title,
                    "statement": f.statement,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "techniques": list(f.techniques),
                    "evidence": [e.get("label") or e.get("ref") for e in f.evidence],
                    "rationale": f.rationale,
                    "edited": f.edited,
                    "model": f.model,
                    "accepted_by": f.reviewed_by.full_name if f.reviewed_by else None,
                    "accepted_at": _iso(f.reviewed_at),
                }
                for f in findings
            ],
            "techniques": list(ai_techniques.values()),
            "unreviewed": pending or 0,
        },
        "analyst": {
            "conclusion": conclusion.strip(),
            "remediation": [step.strip() for step in remediation if step.strip()],
            "author": user.full_name,
            "notes": notes,
        },
        "attack_dataset": attack.dataset_version(),
    }
    # A report leaves the app (as a PDF), so secrets are masked in everything that came
    # from logs or free text: evidence, description, notes, findings and the analyst's text.
    masked = 0
    for key in ("incident", "verified", "ai", "analyst"):
        content[key], n = redact_data(content[key])
        masked += n
    content["masked_values"] = masked
    return content


def content_hash(content: dict[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def create_report(
    db: Session, incident: Incident, user: User, *, conclusion: str, remediation: list[str]
) -> ReportVersion:
    content = build_content(db, incident, user, conclusion=conclusion, remediation=remediation)
    for _ in range(3):  # two analysts saving at once both try the next number
        version = (
            db.scalar(
                select(func.max(ReportVersion.version)).where(
                    ReportVersion.incident_id == incident.id
                )
            )
            or 0
        ) + 1
        content["version"] = version
        report = ReportVersion(
            incident_id=incident.id,
            version=version,
            content=content,
            content_sha256=content_hash(content),
            created_by_id=user.id,
        )
        db.add(report)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            continue
        incident_svc.record(
            db, incident, user, HistoryAction.report_created, field="report", new=f"v{version}"
        )
        db.commit()
        db.refresh(report)
        return report
    raise RuntimeError("couldn't allocate a report version")  # pragma: no cover


def list_reports(db: Session, incident: Incident) -> list[ReportVersion]:
    return list(
        db.scalars(
            select(ReportVersion)
            .where(ReportVersion.incident_id == incident.id)
            .order_by(ReportVersion.version.desc())
        )
    )


def get_report(db: Session, incident: Incident, version: int) -> ReportVersion:
    report = db.scalar(
        select(ReportVersion).where(
            ReportVersion.incident_id == incident.id, ReportVersion.version == version
        )
    )
    if report is None:
        raise NotFound("Report version not found")
    return report


def all_reports(db: Session, *, page: int, page_size: int) -> tuple[list[ReportVersion], int]:
    total = db.scalar(select(func.count()).select_from(ReportVersion)) or 0
    items = list(
        db.scalars(
            select(ReportVersion)
            .order_by(ReportVersion.created_at.desc(), ReportVersion.version.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    )
    return items, total


def latest_inputs(db: Session, incident: Incident) -> dict[str, Any]:
    """The previous version's conclusion and remediation, to prefill the next one."""
    latest = db.scalar(
        select(ReportVersion)
        .where(ReportVersion.incident_id == incident.id)
        .order_by(ReportVersion.version.desc())
        .limit(1)
    )
    if latest is None:
        return {"conclusion": "", "remediation": [], "version": None}
    analyst = latest.content.get("analyst", {})
    return {
        "conclusion": analyst.get("conclusion", ""),
        "remediation": analyst.get("remediation", []),
        "version": latest.version,
    }
