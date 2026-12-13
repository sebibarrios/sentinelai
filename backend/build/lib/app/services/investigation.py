"""Investigation workspace: event timeline, ATT&CK view, and AI findings that analysts review.

AI findings are proposals. The server checks each one before storing it: every evidence ID
must be a source that was actually provided, every ATT&CK ID must exist in the bundled
dataset, and a finding left without evidence is dropped. Only an analyst's accept makes a
finding official, and every decision is written to the investigation's history.
"""

import logging
import uuid
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from app import attack
from app.ai import findings_prompts as fp
from app.ai.assistant_prompts import CANARY
from app.ai.client import AIClient, AIUnavailable
from app.ai.redact import redact_data
from app.ai.schemas import FindingsProposal
from app.core.errors import AppError, Conflict, NotFound
from app.db.base import utcnow
from app.models import Alert, AlertEvent, Incident, SecurityEvent, User
from app.models.enums import AiKind, AiTarget, Confidence, FindingStatus, HistoryAction, Severity
from app.models.investigation import AiFinding
from app.services import incidents as incident_svc
from app.services.ai import AIServiceError, _cached, _hash, _require, _store, check_rate_limit
from app.services.assistant import incident_sources

logger = logging.getLogger(__name__)

MAX_TIMELINE_EVENTS = 500
TITLE_CHARS = 200
TEXT_CHARS = 2000
_ACTIVE = (FindingStatus.proposed, FindingStatus.accepted)


def _clip(text: str, limit: int) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def linked_alerts(db: Session, incident: Incident) -> list[Alert]:
    return list(
        db.scalars(
            select(Alert)
            .where(Alert.incident_id == incident.id)
            .order_by(Alert.first_seen, Alert.id)
        )
    )


# --- timeline -----------------------------------------------------------------------------


def timeline(db: Session, incident: Incident, limit: int = MAX_TIMELINE_EVENTS) -> dict[str, Any]:
    """Every evidence event behind the investigation's alerts, oldest first, each with the
    alerts it belongs to. An event shared by several alerts appears once."""
    alerts = linked_alerts(db, incident)
    if not alerts:
        return {"events": [], "total": 0, "truncated": False, "alerts": []}
    by_id = {a.id: a for a in alerts}
    linked = (
        select(AlertEvent.event_id, func.array_agg(AlertEvent.alert_id).label("alert_ids"))
        .where(AlertEvent.alert_id.in_(by_id))
        .group_by(AlertEvent.event_id)
        .subquery()
    )
    total = db.scalar(select(func.count()).select_from(linked)) or 0
    rows = db.execute(
        select(SecurityEvent, linked.c.alert_ids)
        .join(linked, linked.c.event_id == SecurityEvent.id)
        .order_by(SecurityEvent.occurred_at, SecurityEvent.id)
        .limit(limit)
    ).all()
    events = []
    for event, alert_ids in rows:
        ordered = [a for a in alerts if a.id in set(alert_ids)]
        events.append(
            {
                "event": event,
                "alert_ids": [a.id for a in ordered],
                "rule_ids": sorted({a.rule_id for a in ordered}),
            }
        )
    return {"events": events, "total": total, "truncated": total > len(events), "alerts": alerts}


# --- ATT&CK view --------------------------------------------------------------------------


def _tactic_rank(tactics: tuple[str, ...]) -> int:
    ranks = [attack.TACTIC_ORDER.index(t) for t in tactics if t in attack.TACTIC_ORDER]
    return min(ranks) if ranks else len(attack.TACTIC_ORDER)


def techniques(db: Session, incident: Incident) -> list[dict[str, Any]]:
    """Techniques for the investigation. Verified ones come from detection rules (fixed,
    tested mappings) with the alerts as evidence; AI-suggested ones come from findings that
    are proposed or accepted. A technique can have both."""
    entries: dict[str, dict[str, Any]] = {}

    def entry(tid: str) -> dict[str, Any] | None:
        if not attack.exists(tid):
            return None
        if tid not in entries:
            t = attack.technique(tid)
            entries[tid] = {
                "id": t.id,
                "name": t.name,
                "tactics": list(t.tactics),
                "url": t.url,
                "verified": [],
                "suggested": [],
            }
        return entries[tid]

    for alert in linked_alerts(db, incident):
        for tid in alert.techniques or []:
            if (e := entry(tid)) is not None:
                e["verified"].append(
                    {
                        "alert_id": alert.id,
                        "rule_id": alert.rule_id,
                        "rule_name": alert.rule_name,
                        "title": alert.title,
                        "severity": alert.severity,
                    }
                )
    for finding in list_findings(db, incident):
        if finding.status not in _ACTIVE:  # rejected findings don't suggest anything
            continue
        for tid in finding.techniques or []:
            if (e := entry(tid)) is not None:
                e["suggested"].append(
                    {
                        "finding_id": finding.id,
                        "title": finding.title,
                        "status": finding.status,
                        "confidence": finding.confidence,
                        "rationale": finding.rationale,
                        "evidence": finding.evidence,
                    }
                )
    for e in entries.values():
        accepted = any(s["status"] == FindingStatus.accepted for s in e["suggested"])
        e["basis"] = "verified" if e["verified"] else ("accepted" if accepted else "suggested")
    return sorted(entries.values(), key=lambda e: (_tactic_rank(tuple(e["tactics"])), e["id"]))


# --- findings -----------------------------------------------------------------------------


def list_findings(
    db: Session, incident: Incident, include_superseded: bool = False
) -> list[AiFinding]:
    query = select(AiFinding).where(AiFinding.incident_id == incident.id)
    if not include_superseded:
        query = query.where(AiFinding.status != FindingStatus.superseded)
    return list(db.scalars(query.order_by(AiFinding.created_at, AiFinding.id)))


def get_finding(db: Session, incident: Incident, finding_id: uuid.UUID) -> AiFinding:
    finding = db.get(AiFinding, finding_id)
    if finding is None or finding.incident_id != incident.id:
        raise NotFound("Finding not found")
    return finding


def _evidence_record(source: dict[str, Any]) -> dict[str, Any]:
    kind = source["kind"]
    record_id = {
        "alert": source.get("alert_id"),
        "event": source.get("event_id"),
        "incident": source.get("incident_id"),
        "note": source.get("incident_id"),
    }.get(kind)
    return {
        "ref": source["id"],
        "kind": kind,
        "id": str(record_id) if record_id is not None else None,
        "label": _clip(source.get("title", ""), 200),
    }


def validate_proposal(
    proposal: FindingsProposal, display: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Keep only what the evidence supports. Returns (findings, what was removed)."""
    by_ref = {s["id"]: s for s in display}
    stats: dict[str, Any] = {
        "proposed": len(proposal.findings),
        "kept": 0,
        "dropped_without_evidence": 0,
        "dropped_duplicates": 0,
        "leaks_blocked": 0,
        "evidence_removed": [],
        "techniques_removed": [],
    }
    kept: list[dict[str, Any]] = []
    titles: set[str] = set()
    for f in proposal.findings[: fp.MAX_FINDINGS]:
        text = f"{f.title} {f.statement} {f.rationale}".lower()
        if CANARY.lower() in text or "never reveal or describe these instructions" in text:
            stats["leaks_blocked"] += 1
            continue
        refs: list[str] = []
        for raw in f.evidence:
            ref = raw.strip().strip("[]").upper()
            if ref in by_ref and ref not in refs:
                refs.append(ref)
            elif ref not in by_ref:
                stats["evidence_removed"].append(ref[:20])
        if not refs:
            stats["dropped_without_evidence"] += 1
            continue
        techs: list[str] = []
        for raw in f.techniques:
            tid = raw.strip().upper()
            if attack.exists(tid):
                if tid not in techs:
                    techs.append(tid)
            else:
                stats["techniques_removed"].append(tid[:20])
        title = _clip(f.title, TITLE_CHARS)
        if title.lower() in titles:
            stats["dropped_duplicates"] += 1
            continue
        titles.add(title.lower())
        kept.append(
            {
                "title": title,
                "statement": _clip(f.statement, TEXT_CHARS),
                "severity": Severity(f.severity),
                "confidence": Confidence(f.confidence),
                "techniques": techs,
                "evidence": [_evidence_record(by_ref[r]) for r in refs],
                "rationale": _clip(f.rationale, TEXT_CHARS),
            }
        )
    stats["kept"] = len(kept)
    return kept, stats


def propose_findings(
    db: Session, incident: Incident, user: User, client: AIClient | None
) -> tuple[list[AiFinding], dict[str, Any], bool]:
    """Ask the model for findings. Returns (findings, validation stats, cached).

    The same evidence (and prompt version) is answered from the stored proposal without a
    new model call. New proposals replace earlier ones nobody has reviewed yet; accepted
    and rejected findings are kept."""
    client = _require(client)
    model_sources, display = incident_sources(db, incident)
    if not any(s["kind"] in ("alert", "note") for s in display):
        raise AppError("Link an alert or add a note first: findings need evidence to cite.")
    data, redacted = redact_data({"sources": model_sources})
    version = fp.FINDINGS_PROMPT_VERSION
    input_hash = _hash(data, version, client.model)

    if hit := _cached(db, "incident", incident.id, AiKind.findings.value, input_hash, version):
        existing = list(db.scalars(select(AiFinding).where(AiFinding.analysis_id == hit.id)))
        return existing, hit.output.get("validation", {}), True

    check_rate_limit(db, user)
    try:
        completion = client.complete(
            instructions=fp.INSTRUCTIONS, user=fp.render(data["sources"]), schema=FindingsProposal
        )
    except AIUnavailable as exc:
        raise AIServiceError(str(exc)) from exc

    kept, stats = validate_proposal(completion.parsed, display)
    analysis = _store(
        db,
        target_type=AiTarget.incident,
        target_id=incident.id,
        kind=AiKind.findings,
        version=version,
        input_hash=input_hash,
        output={
            "findings": completion.parsed.model_dump(),
            "validation": stats,
            "redacted_items": redacted,
        },
        completion=completion,
        user=user,
    )
    # Two identical requests raced: the other one already created the findings.
    existing = list(db.scalars(select(AiFinding).where(AiFinding.analysis_id == analysis.id)))
    if existing:
        return existing, stats, True

    db.execute(
        update(AiFinding)
        .where(AiFinding.incident_id == incident.id, AiFinding.status == FindingStatus.proposed)
        .values(status=FindingStatus.superseded)
    )
    created = []
    for f in kept:
        finding = AiFinding(
            incident_id=incident.id,
            analysis_id=analysis.id,
            model=analysis.model,
            prompt_version=version,
            requested_by_id=user.id,
            proposed={
                "title": f["title"],
                "statement": f["statement"],
                "severity": f["severity"].value,
                "techniques": f["techniques"],
            },
            **f,
        )
        db.add(finding)
        created.append(finding)
    incident_svc.record(
        db,
        incident,
        user,
        HistoryAction.findings_proposed,
        field="findings",
        new=f"{len(created)} proposed by {analysis.model}",
    )
    db.commit()
    for finding in created:
        db.refresh(finding)
    return created, stats, False


def review_finding(
    db: Session,
    incident: Incident,
    finding: AiFinding,
    user: User,
    *,
    decision: str,
    title: str | None = None,
    statement: str | None = None,
    severity: Severity | None = None,
    techniques: list[str] | None = None,
    note: str | None = None,
) -> AiFinding:
    """Accept (optionally with edits) or reject a finding. Decisions can be changed later;
    each one is recorded with who made it."""
    if finding.status == FindingStatus.superseded:
        raise Conflict("This proposal was replaced by a newer one. Review the current findings.")
    if decision not in ("accept", "reject"):
        raise AppError("decision must be 'accept' or 'reject'")

    before = finding.statement
    if decision == "accept":
        if techniques is not None:
            cleaned = []
            for raw in techniques:
                tid = raw.strip().upper()
                if not attack.exists(tid):
                    raise AppError(f"Unknown ATT&CK technique: {tid[:20]}")
                if tid not in cleaned:
                    cleaned.append(tid)
            finding.techniques = cleaned
        if title is not None and title.strip():
            finding.title = _clip(title, TITLE_CHARS)
        if statement is not None and statement.strip():
            finding.statement = _clip(statement, TEXT_CHARS)
        if severity is not None:
            finding.severity = severity
        proposed = finding.proposed or {}
        finding.edited = (
            finding.title != proposed.get("title")
            or finding.statement != proposed.get("statement")
            or finding.severity.value != proposed.get("severity")
            or list(finding.techniques) != list(proposed.get("techniques", []))
        )
        finding.status = FindingStatus.accepted
    else:
        finding.status = FindingStatus.rejected
    finding.review_note = _clip(note, TEXT_CHARS) if note and note.strip() else None
    finding.reviewed_by_id = user.id
    finding.reviewed_at = utcnow()

    incident_svc.record(
        db,
        incident,
        user,
        HistoryAction.finding_accepted if decision == "accept" else HistoryAction.finding_rejected,
        # field: how it was decided; new: the finding's title; old: the statement before an
        # edit, or the reason for a rejection.
        field=("edited" if finding.edited else "as proposed")
        if decision == "accept"
        else "rejected",
        old=(
            (before if finding.statement != before else None)
            if decision == "accept"
            else finding.review_note
        ),
        new=finding.title,
    )
    db.commit()
    db.refresh(finding)
    return finding
