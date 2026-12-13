"""Versioned incident reports and PDF export."""

import base64
import csv
import io
import time
from datetime import UTC, datetime, timedelta

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select

from app.models import AuditLog, IncidentHistory, User
from app.models.enums import Confidence, FindingStatus, Role, Severity
from app.models.investigation import AiFinding, ReportVersion
from app.reports.pdf import clean, render
from app.services.reports import content_hash

API = "/api/v1"
ENCODED = base64.b64encode("IEX whoami".encode("utf-16-le")).decode()


def _csv(rows, fields):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode()


@pytest.fixture
def incident(analyst_client):
    """An investigation from a suspicious-PowerShell alert whose command line has a secret."""
    now = datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=5)
    fields = [
        "timestamp",
        "event_code",
        "host",
        "username",
        "process_name",
        "parent_process",
        "command_line",
    ]
    rows = [
        {
            "timestamp": now.isoformat(),
            "event_code": "4688",
            "host": "WS-07",
            "username": "søren.ølsen",
            "process_name": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "parent_process": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "command_line": f"powershell -nop -w hidden -enc {ENCODED} -Password Sup3rS3cret!",
        }
    ]
    r = analyst_client.post(f"{API}/uploads", files={"file": ("ps.csv", _csv(rows, fields))})
    assert r.status_code == 201, r.text
    alert = analyst_client.get(f"{API}/alerts", params={"rule_id": "WIN-001"}).json()["items"][0]
    return analyst_client.post(f"{API}/alerts/{alert['id']}/promote").json()["incident_id"]


def _finding(db, incident_id, status, title, user_email="analyst@example.com", **kw):
    user = db.scalar(select(User).where(User.email == user_email))
    f = AiFinding(
        incident_id=incident_id,
        status=status,
        title=title,
        statement=kw.get("statement", f"{title} statement."),
        severity=Severity.high,
        confidence=Confidence.medium,
        rationale="Because the evidence says so.",
        techniques=kw.get("techniques", ["T1059.001"]),
        evidence=[{"ref": "A1", "kind": "alert", "id": None, "label": "WIN-001 alert"}],
        proposed={"title": title, "statement": "", "severity": "high", "techniques": []},
        edited=kw.get("edited", False),
        model="fake-analyst-1",
        prompt_version="findings-v1",
        requested_by_id=user.id,
        reviewed_by_id=user.id if status != FindingStatus.proposed else None,
        reviewed_at=datetime.now(UTC) if status != FindingStatus.proposed else None,
    )
    db.add(f)
    db.commit()
    return f


def create(client, inc, conclusion="Malicious document; host contained.", steps=None):
    return client.post(
        f"{API}/incidents/{inc}/reports",
        json={"conclusion": conclusion, "remediation": steps or ["Reimage WS-07", "Reset jdoe"]},
    )


def pdf_text(data: bytes) -> str:
    return "\n".join(page.extract_text() or "" for page in PdfReader(io.BytesIO(data)).pages)


# --- content -------------------------------------------------------------------------------


def test_report_separates_verified_ai_and_analyst_content(db, analyst_client, incident):
    _finding(
        db,
        incident,
        FindingStatus.accepted,
        "Word launched hidden PowerShell",
        techniques=["T1059.001", "T1204.002"],
        edited=True,
    )
    _finding(db, incident, FindingStatus.rejected, "Rejected idea")
    _finding(db, incident, FindingStatus.proposed, "Not reviewed yet")

    r = create(analyst_client, incident)
    assert r.status_code == 201, r.text
    report = r.json()
    c = report["content"]
    assert report["version"] == 1 and c["version"] == 1
    assert report["content_sha256"] == content_hash(c)

    v = c["verified"]
    assert [a["rule_id"] for a in v["alerts"]] == ["WIN-001"]
    assert v["timeline_total"] == 1 and v["timeline"][0]["host"] == "WS-07"
    assert [t["id"] for t in v["techniques"]] == ["T1059.001"]
    assert v["entities"]["hosts"] == ["WS-07"] and v["entities"]["accounts"] == ["søren.ølsen"]

    ai = c["ai"]
    assert [f["title"] for f in ai["findings"]] == ["Word launched hidden PowerShell"]
    assert ai["findings"][0]["accepted_by"] == "Analyst" and ai["findings"][0]["edited"]
    # Only techniques the rules didn't already verify are listed as AI-suggested.
    assert [t["id"] for t in ai["techniques"]] == ["T1204.002"]
    assert ai["unreviewed"] == 1

    assert c["analyst"]["conclusion"] == "Malicious document; host contained."
    assert c["analyst"]["remediation"] == ["Reimage WS-07", "Reset jdoe"]


def test_secrets_are_masked_in_reports(db, analyst_client, incident):
    analyst_client.post(
        f"{API}/incidents/{incident}/notes", json={"body": "Found api_key=sk-live-abc123def456ghi"}
    )
    c = create(analyst_client, incident, conclusion="Rotate password=Hunter22 now.").json()[
        "content"
    ]
    text = str(c)
    for secret in ("Sup3rS3cret!", "sk-live-abc123def456ghi", "Hunter22"):
        assert secret not in text
    assert c["masked_values"] >= 3
    assert "[REDACTED:password]" in c["verified"]["timeline"][0]["command_line"]


def test_saved_versions_never_change(db, analyst_client, incident):
    first = create(analyst_client, incident).json()
    analyst_client.patch(
        f"{API}/incidents/{incident}", json={"title": "Renamed", "status": "contained"}
    )
    _finding(db, incident, FindingStatus.accepted, "Added later")
    second = create(analyst_client, incident, conclusion="Updated").json()
    assert second["version"] == 2 and second["incident_title"] == "Renamed"

    stored = analyst_client.get(f"{API}/incidents/{incident}/reports/1").json()
    assert stored["content"] == first["content"]
    assert stored["content_sha256"] == first["content_sha256"] == content_hash(stored["content"])
    assert stored["content"]["ai"]["findings"] == []
    assert [
        r["version"] for r in analyst_client.get(f"{API}/incidents/{incident}/reports").json()
    ] == [2, 1]

    history = db.scalars(
        select(IncidentHistory.new_value).where(IncidentHistory.action == "report_created")
    ).all()
    assert history == ["v1", "v2"]
    assert (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "report.created")
        )
        == 2
    )


def test_draft_previews_without_saving_and_prefills_the_last_version(db, analyst_client, incident):
    draft = analyst_client.get(f"{API}/incidents/{incident}/reports/draft").json()
    assert draft["prefill"] == {"conclusion": "", "remediation": [], "version": None}
    assert draft["content"]["verified"]["alerts"]
    assert db.scalar(select(func.count()).select_from(ReportVersion)) == 0

    create(analyst_client, incident, conclusion="First take", steps=["Step A"])
    prefill = analyst_client.get(f"{API}/incidents/{incident}/reports/draft").json()["prefill"]
    assert prefill == {"conclusion": "First take", "remediation": ["Step A"], "version": 1}


def test_report_input_is_validated(analyst_client, incident):
    assert create(analyst_client, incident, conclusion="").status_code == 422
    assert create(analyst_client, incident, steps=["x" * 1001]).status_code == 422
    assert create(analyst_client, incident, steps=["step"] * 26).status_code == 422
    assert analyst_client.get(f"{API}/incidents/{incident}/reports/9").status_code == 404


def test_viewers_can_read_and_export_but_not_write(
    client, make_user, login, analyst_client, incident
):
    create(analyst_client, incident)
    client.post(f"{API}/auth/logout")
    make_user("viewer@example.com", Role.viewer)
    login("viewer@example.com")
    assert client.get(f"{API}/incidents/{incident}/reports/1").status_code == 200
    assert client.get(f"{API}/incidents/{incident}/reports/1/pdf").status_code == 200
    assert client.get(f"{API}/reports").json()["total"] == 1
    assert create(client, incident).status_code == 403
    assert client.get(f"{API}/incidents/{incident}/reports/draft").status_code == 403


# --- PDF -----------------------------------------------------------------------------------


def test_pdf_is_rendered_from_the_stored_version(db, analyst_client, incident):
    _finding(db, incident, FindingStatus.accepted, "Word launched hidden PowerShell")
    report = create(analyst_client, incident).json()
    analyst_client.patch(f"{API}/incidents/{incident}", json={"title": "Changed afterwards"})

    r = analyst_client.get(f"{API}/incidents/{incident}/reports/1/pdf")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"].endswith('-report-v1.pdf"')
    assert r.content.startswith(b"%PDF-")
    text = pdf_text(r.content)
    for expected in (
        "Verified evidence",
        "AI interpretation",
        "Analyst conclusion",
        "Word launched hidden PowerShell",
        "søren.ølsen",  # Unicode survives (bundled font)
        report["content_sha256"][:16],
        "Reimage WS-07",
    ):
        assert expected in text, expected
    assert "Changed afterwards" not in text  # the stored version, not the live incident
    assert "Sup3rS3cret!" not in text
    assert (
        db.scalar(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == "report.exported")
        )
        == 1
    )


def test_pdf_text_cannot_carry_controls_or_bidi_overrides():
    assert clean("evil\u202etxt.exe\x00\x1b[31m\u200b") == "eviltxt.exe[31m"
    assert clean(None) == "" and clean("a\tb") == "a    b"


def _big_content() -> dict:
    """The largest report the caps allow (services/reports.py)."""
    from app.services import reports as r

    token = "A" * 10_000  # an unbroken encoded command
    return {
        "version": 3,
        "incident": {
            "reference": "INC-0099",
            "title": "t" * 200,
            "severity": "high",
            "status": "open",
            "description": "d " * (r.DESCRIPTION_CHARS // 2),
        },
        "generated": {"at": "2026-12-12T00:00:00Z", "by": "Tester"},
        "verified": {
            "alerts": [
                {
                    "rule_id": "WIN-001",
                    "rule_name": "r",
                    "title": "t" * 300,
                    "severity": "high",
                    "first_seen": None,
                    "last_seen": None,
                    "event_count": 5,
                }
            ]
            * 15,
            "timeline": [
                {
                    "time": "2026-12-12T00:00:00Z",
                    "category": "process",
                    "action": "start",
                    "outcome": "success",
                    "rules": ["WIN-001"],
                    "command_line": token[: r.COMMAND_CHARS],
                    "host": "WS-07",
                }
            ]
            * r.TIMELINE_EVENTS,
            "timeline_total": 500,
            "techniques": [],
            "entities": {"accounts": ["a" * 128] * r.MAX_ENTITIES},
        },
        "ai": {
            "findings": [
                {
                    "title": "f" * 200,
                    "statement": "s " * 1000,
                    "severity": "high",
                    "confidence": "low",
                    "techniques": [],
                    "evidence": [token[:200]],
                    "rationale": "r " * 1000,
                    "model": "m",
                }
            ]
            * r.MAX_FINDINGS,
            "techniques": [],
            "unreviewed": 3,
        },
        "analyst": {
            "conclusion": "c " * 2500,
            "remediation": ["x " * 500] * 25,
            "author": "A",
            "notes": [{"time": None, "author": "A", "body": "n " * (r.NOTE_CHARS // 2)}]
            * r.MAX_NOTES,
        },
        "masked_values": 0,
    }


def test_the_largest_report_renders_in_bounded_time():
    # A guard against catastrophic slowdowns, not a benchmark: CI runs under coverage on
    # shared machines, several times slower than production.
    start = time.perf_counter()
    data = render(_big_content(), "f" * 64)
    elapsed = time.perf_counter() - start
    assert data.startswith(b"%PDF-") and elapsed < 60, elapsed
    assert len(PdfReader(io.BytesIO(data)).pages) < 120


def test_long_free_text_is_clipped_with_a_marker(db, analyst_client, incident):
    from app.services.reports import NOTE_CHARS, TRUNCATED

    analyst_client.post(f"{API}/incidents/{incident}/notes", json={"body": "x" * 9000})
    note = create(analyst_client, incident).json()["content"]["analyst"]["notes"][-1]["body"]
    assert note.endswith(TRUNCATED) and len(note) == NOTE_CHARS + len(TRUNCATED)


def test_pdfs_are_rendered_once_per_version(analyst_client, incident, monkeypatch):
    from app.api.v1 import reports as routes
    from app.reports import cache

    cache.clear()
    calls = []
    real = routes.render

    def counting(content, sha):
        calls.append(sha)
        return real(content, sha)

    monkeypatch.setattr(routes, "render", counting)
    create(analyst_client, incident)
    first = analyst_client.get(f"{API}/incidents/{incident}/reports/1/pdf").content
    second = analyst_client.get(f"{API}/incidents/{incident}/reports/1/pdf").content
    assert first == second and len(calls) == 1


def test_saving_and_exporting_are_rate_limited(analyst_client, incident, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "report_versions_per_hour", 1)
    monkeypatch.setattr(get_settings(), "report_exports_per_hour", 1)
    assert create(analyst_client, incident).status_code == 201
    assert create(analyst_client, incident).status_code == 429
    assert analyst_client.get(f"{API}/incidents/{incident}/reports/1/pdf").status_code == 200
    assert analyst_client.get(f"{API}/incidents/{incident}/reports/1/pdf").status_code == 429


def test_simultaneous_saves_get_distinct_versions(analyst_client, incident):
    """Two analysts saving at once both try the next number; neither may fail or overwrite."""
    import threading
    import uuid

    from app.db.session import SessionLocal
    from app.models import Incident
    from app.services import reports as svc

    barrier = threading.Barrier(6)
    results: list[int | str] = []

    def save(i: int) -> None:
        with SessionLocal() as s:
            inc = s.get(Incident, uuid.UUID(incident))
            user = s.scalar(select(User).where(User.email == "analyst@example.com"))
            barrier.wait()
            try:
                results.append(
                    svc.create_report(s, inc, user, conclusion=f"c{i}", remediation=[]).version
                )
            except Exception as exc:  # recorded so the assertion shows it
                results.append(repr(exc))

    threads = [threading.Thread(target=save, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(isinstance(r, int) for r in results), results
    assert sorted(results) == [1, 2, 3, 4, 5, 6], results
