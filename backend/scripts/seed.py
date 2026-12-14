"""Create demo users, sample incidents, and a synthetic log upload with alerts.

Usage:  python -m scripts.seed
Demo passwords come from SEED_PASSWORD (default only allowed outside production).
SEED_ADMIN_PASSWORD, if set, gives the admin account its own password, so a public demo
can share the analyst and viewer logins without handing out admin rights.

Safe to run more than once, and meant to run on every start of a public demo: incidents
and uploads are only created once, and the analyst and viewer accounts are restored
(password, role, active) so a visitor who changes them can't lock others out for long.
"""

import csv
import io
import os
import sys
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.db.session import SessionLocal
from app.ingest.synthetic import ALL_FIELDS, generate, generate_host_telemetry
from app.models import Incident, LogUpload, SecurityEvent, User
from app.models.enums import EventCategory, IncidentStatus, Role, Severity
from app.schemas.incident import IncidentCreate, IncidentUpdate
from app.services import incidents as svc
from app.services.uploads import ingest_upload

DEMO_USERS = [
    ("admin@sentinel.demo", "Avery Admin", Role.admin),
    ("analyst@sentinel.demo", "Jordan Analyst", Role.analyst),
    ("viewer@sentinel.demo", "Riley Viewer", Role.viewer),
]

DEMO_INCIDENTS = [
    (
        "Brute-force attempts against VPN accounts",
        "Repeated failed logins from 203.0.113.0/24 against several VPN users.",
        Severity.high,
        IncidentStatus.investigating,
    ),
    (
        "Successful login after password spraying",
        "jdoe logged in from 198.51.100.23 after 14 failures across multiple accounts.",
        Severity.critical,
        IncidentStatus.open,
    ),
    (
        "Port scan from external host",
        "192.0.2.77 probed 40 ports on the bastion host within two minutes.",
        Severity.medium,
        IncidentStatus.contained,
    ),
    (
        "Off-hours admin login",
        "Admin console login at 03:12 UTC; confirmed as scheduled maintenance.",
        Severity.low,
        IncidentStatus.closed,
    ),
]


def restore_shared_demo_user(user: User, name: str, role: Role, password: str) -> None:
    """Undo anything a visitor changed on a shared demo login."""
    if not verify_password(password, user.password_hash):
        user.password_hash = hash_password(password)
        user.session_version += 1  # sign out whoever changed it
    user.full_name = name
    user.role = role
    user.is_active = True


# Columns that move with the demo timeline. Event and alert times shift as-is; record
# times (created/updated/closed) are capped at "now" so later edits never land in the
# future. Users, rate-limit counters and AI usage are left alone: shifting those would
# change who is locked out or how much AI budget is left.
_EVENT_TIMES = {
    "security_events": ["occurred_at"],
    "alerts": ["first_seen", "last_seen"],
}
_RECORD_TIMES = {
    "alerts": ["created_at", "updated_at"],
    "incidents": ["created_at", "updated_at", "closed_at"],
    "incident_notes": ["created_at"],
    "incident_history": ["created_at"],
    "log_uploads": ["created_at", "completed_at"],
    # AI output on those records moves with them, or an incident "opened 3 minutes ago"
    # would show a finding "accepted 2 days ago". Saved report versions are snapshots
    # and keep their time, like the event times written into their content.
    "ai_analyses": ["created_at"],
    "ai_findings": ["created_at", "reviewed_at"],
}
_STALE_AFTER = timedelta(hours=6)


def keep_demo_timeline_recent(db: Session, now: datetime | None = None) -> timedelta | None:
    """Shift the whole dataset forward so the newest event is "now".

    The public demo's data is synthetic and generated once, so without this its
    dashboard's default 24-hour view goes empty a day after deployment. Runs on every
    start of the demo API (DEMO_KEEP_RECENT=true). Returns the shift applied, if any.
    """
    now = now or datetime.now(UTC)
    newest = db.scalar(select(func.max(SecurityEvent.occurred_at)))
    if newest is None or now - newest < _STALE_AFTER:
        return None
    delta = now - newest
    for table, columns in _EVENT_TIMES.items():
        sets = ", ".join(f"{c} = {c} + :delta" for c in columns)
        db.execute(text(f"UPDATE {table} SET {sets}"), {"delta": delta})  # noqa: S608
    for table, columns in _RECORD_TIMES.items():
        # LEAST ignores NULLs, so an unset time (an open incident's closed_at) must be
        # kept NULL explicitly, or it would become "now".
        sets = ", ".join(
            f"{c} = CASE WHEN {c} IS NULL THEN NULL ELSE LEAST({c} + :delta, :now) END"
            for c in columns
        )
        db.execute(text(f"UPDATE {table} SET {sets}"), {"delta": delta, "now": now})  # noqa: S608
    db.commit()
    return delta


def repair_unset_times(db: Session) -> int:
    """Clear completion times that their record's status says can't be set.

    An earlier version of the timeline shift turned unset times into "now"; this
    restores the rules (closed_at only on resolved/closed incidents, completed_at only
    on completed uploads). Safe to run every start. Returns the rows fixed.
    """
    fixed = db.execute(
        text(
            "UPDATE incidents SET closed_at = NULL "
            "WHERE closed_at IS NOT NULL AND status NOT IN ('resolved', 'closed')"
        )
    ).rowcount
    fixed += db.execute(
        text(
            "UPDATE log_uploads SET completed_at = NULL "
            "WHERE completed_at IS NOT NULL AND status <> 'completed'"
        )
    ).rowcount
    db.commit()
    return fixed


def main() -> None:
    settings = get_settings()
    password = os.environ.get("SEED_PASSWORD")
    if not password:
        if settings.is_production:
            sys.exit("Set SEED_PASSWORD to seed a production database.")
        password = "SentinelDemo2026"  # noqa: S105 - local development only

    db = SessionLocal()
    try:
        users: dict[Role, User] = {}
        admin_password = os.environ.get("SEED_ADMIN_PASSWORD") or password
        for email, name, role in DEMO_USERS:
            user = db.scalar(select(User).where(User.email == email))
            if user is None:
                user = User(
                    email=email,
                    full_name=name,
                    role=role,
                    password_hash=hash_password(admin_password if role == Role.admin else password),
                )
                db.add(user)
                db.commit()
                print(f"created {role.value:8} {email}")
            elif role != Role.admin:
                restore_shared_demo_user(user, name, role, password)
                db.commit()
            users[role] = user

        if (db.scalar(select(func.count()).select_from(Incident)) or 0) == 0:
            analyst = users[Role.analyst]
            for title, description, severity, status in DEMO_INCIDENTS:
                inc = svc.create_incident(
                    db,
                    IncidentCreate(
                        title=title,
                        description=description,
                        severity=severity,
                        assignee_id=analyst.id,
                    ),
                    analyst,
                )
                if status != IncidentStatus.open:
                    svc.update_incident(db, inc, IncidentUpdate(status=status), analyst)
            svc.add_note(
                db,
                inc,
                "Verified with the change calendar; no further action.",
                analyst,
            )
            print(f"created {len(DEMO_INCIDENTS)} demo incidents")

        if (db.scalar(select(func.count()).select_from(LogUpload)) or 0) == 0:
            # Fresh synthetic log ending now, so dashboard time ranges show activity.
            log = generate()
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=list(log.rows[0]))
            writer.writeheader()
            writer.writerows(log.rows)
            upload = ingest_upload(
                db,
                filename="demo-auth-network-24h.csv",
                content=buf.getvalue().encode(),
                user=users[Role.analyst],
                max_rows=settings.max_upload_rows,
            )
            print(f"ingested {upload.rows_parsed} events -> {upload.alerts_created} alerts")

        has_host_telemetry = db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
            .where(SecurityEvent.category == EventCategory.process)
        )
        if not has_host_telemetry:
            # Windows process/service events, DNS and C2 traffic (added in v2), also for
            # demo databases seeded before it existed.
            host = generate_host_telemetry()
            buf = io.StringIO()
            writer = csv.DictWriter(buf, fieldnames=ALL_FIELDS)
            writer.writeheader()
            writer.writerows(host.rows)
            upload = ingest_upload(
                db,
                filename="demo-windows-dns-24h.csv",
                content=buf.getvalue().encode(),
                user=users[Role.analyst],
                max_rows=settings.max_upload_rows,
            )
            print(f"ingested {upload.rows_parsed} host events -> {upload.alerts_created} alerts")

        if os.environ.get("DEMO_KEEP_RECENT", "").lower() in {"1", "true", "yes"}:
            if fixed := repair_unset_times(db):
                print(f"cleared {fixed} completion times that didn't match their status")
            shifted = keep_demo_timeline_recent(db)
            if shifted:
                print(f"moved the demo timeline forward by {shifted}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
