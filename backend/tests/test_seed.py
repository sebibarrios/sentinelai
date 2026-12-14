"""The seed script runs on every start of the public demo, so it must be safe to repeat."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text

from app.core.security import verify_password
from app.models import Alert, Incident, LogUpload, SecurityEvent, User
from app.models.enums import Role
from scripts import seed


def _user(db, email: str) -> User:
    db.expire_all()
    return db.scalar(select(User).where(User.email == email))


def test_seed_is_repeatable_and_keeps_the_admin_password_separate(db, monkeypatch):
    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "private-admin-pass")
    seed.main()
    seed.main()

    assert db.scalar(select(func.count()).select_from(User)) == 3
    assert db.scalar(select(func.count()).select_from(Incident)) == len(seed.DEMO_INCIDENTS)
    # Two demo uploads (sign-in/network, Windows/DNS), each created once.
    uploads = db.scalars(select(LogUpload.original_filename).order_by(LogUpload.created_at))
    assert list(uploads) == ["demo-auth-network-24h.csv", "demo-windows-dns-24h.csv"]
    admin = _user(db, "admin@sentinel.demo")
    assert verify_password("private-admin-pass", admin.password_hash)
    assert not verify_password("shared-demo-pass", admin.password_hash)
    assert verify_password("shared-demo-pass", _user(db, "analyst@sentinel.demo").password_hash)


def test_reseeding_undoes_a_visitor_tampering_with_shared_demo_logins(db, monkeypatch):
    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    seed.main()
    viewer = _user(db, "viewer@sentinel.demo")
    viewer.password_hash = "changed-by-a-visitor"
    viewer.role = Role.admin
    viewer.is_active = False
    version = viewer.session_version
    db.commit()

    seed.main()

    viewer = _user(db, "viewer@sentinel.demo")
    assert verify_password("shared-demo-pass", viewer.password_hash)
    assert viewer.role == Role.viewer
    assert viewer.is_active
    assert viewer.session_version == version + 1  # the visitor's session is ended


def test_stale_demo_timeline_moves_forward_keeping_spacing_and_nothing_in_the_future(
    db, monkeypatch
):
    """The public demo's synthetic data must not age out of the dashboard's 24h view."""
    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    seed.main()
    # Simulate the demo sitting untouched for two weeks.
    db.execute(text("UPDATE security_events SET occurred_at = occurred_at - interval '14 days'"))
    db.execute(
        text(
            "UPDATE alerts SET first_seen = first_seen - interval '14 days', "
            "last_seen = last_seen - interval '14 days'"
        )
    )
    db.execute(text("UPDATE incidents SET created_at = created_at - interval '14 days'"))
    db.commit()

    def snapshot():
        db.expire_all()
        oldest, newest = db.execute(
            select(func.min(SecurityEvent.occurred_at), func.max(SecurityEvent.occurred_at))
        ).one()
        alert = db.scalar(select(Alert).order_by(Alert.first_seen).limit(1))
        return oldest, newest, alert.first_seen - oldest

    oldest_before, newest_before, alert_offset_before = snapshot()
    now = datetime.now(UTC)
    shifted = seed.keep_demo_timeline_recent(db, now=now)

    oldest, newest, alert_offset = snapshot()
    assert shifted is not None and shifted > timedelta(days=13)
    assert abs((newest - now).total_seconds()) < 1  # newest event is now
    assert newest - oldest == newest_before - oldest_before  # spacing kept
    assert alert_offset == alert_offset_before  # alerts moved with their events
    # An incident edited just now (updated_at wasn't backdated) must not jump into
    # the future: record times are capped at now.
    assert db.scalar(select(func.max(Incident.updated_at))) <= now
    assert db.scalar(select(func.max(Incident.created_at))) <= now
    # Unset times stay unset: open incidents must not gain a closed time.
    open_closed_at = db.scalars(
        select(Incident.closed_at).where(Incident.status.not_in(["resolved", "closed"]))
    ).all()
    assert open_closed_at and all(t is None for t in open_closed_at)
    # Fresh data is left alone.
    assert seed.keep_demo_timeline_recent(db, now=now) is None


def test_repair_clears_completion_times_that_contradict_status(db, monkeypatch):
    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    seed.main()
    db.execute(text("UPDATE incidents SET closed_at = now()"))  # the earlier bug's damage
    db.commit()
    assert seed.repair_unset_times(db) == 3  # the three demo incidents that aren't closed
    db.expire_all()
    rows = db.execute(select(Incident.status, Incident.closed_at)).all()
    assert all((t is not None) == (s.value in {"resolved", "closed"}) for s, t in rows)
    assert seed.repair_unset_times(db) == 0


def test_a_demo_seeded_before_host_telemetry_gets_it_on_the_next_start(db, monkeypatch):
    """The live demo was seeded with sign-in/network data only; its next start must add
    the Windows/DNS upload without touching what's there."""
    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    seed.main()
    db.execute(text("DELETE FROM log_uploads WHERE original_filename = 'demo-windows-dns-24h.csv'"))
    db.commit()
    seed.main()
    names = db.scalars(select(LogUpload.original_filename).order_by(LogUpload.created_at)).all()
    assert names == ["demo-auth-network-24h.csv", "demo-windows-dns-24h.csv"]


def test_ai_findings_move_with_the_demo_timeline(db, monkeypatch):
    """An incident 'opened 3 minutes ago' must not show a finding 'accepted 2 weeks ago'."""
    from app.models import AiFinding
    from app.models.enums import Confidence, FindingStatus, Severity

    monkeypatch.setenv("SEED_PASSWORD", "shared-demo-pass")
    monkeypatch.setenv("SEED_ADMIN_PASSWORD", "private-admin-pass")
    seed.main()
    incident = db.scalar(select(Incident).limit(1))
    analyst = _user(db, "analyst@sentinel.demo")
    long_ago = datetime.now(UTC) - timedelta(days=14)
    db.add_all(
        [
            AiFinding(
                incident_id=incident.id,
                status=FindingStatus.accepted,
                title="a",
                statement="s",
                severity=Severity.high,
                confidence=Confidence.high,
                proposed={},
                model="m",
                prompt_version="p",
                requested_by_id=analyst.id,
                created_at=long_ago,
                reviewed_at=long_ago,
            ),
            AiFinding(
                incident_id=incident.id,
                status=FindingStatus.proposed,
                title="b",
                statement="s",
                severity=Severity.high,
                confidence=Confidence.high,
                proposed={},
                model="m",
                prompt_version="p",
                requested_by_id=analyst.id,
                created_at=long_ago,
            ),
        ]
    )
    db.execute(text("UPDATE security_events SET occurred_at = occurred_at - interval '14 days'"))
    db.commit()
    now = datetime.now(UTC)
    assert seed.keep_demo_timeline_recent(db, now=now) is not None
    db.expire_all()
    findings = {f.title: f for f in db.scalars(select(AiFinding))}
    assert findings["a"].created_at > now - timedelta(days=1)
    assert findings["a"].reviewed_at > now - timedelta(days=1)
    assert findings["b"].reviewed_at is None  # unset stays unset
    assert all(f.created_at <= now for f in findings.values())
