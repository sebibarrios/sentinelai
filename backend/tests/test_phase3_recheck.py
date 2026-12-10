"""Regression tests for problems found in the Phase 3 recheck."""

import time
from datetime import UTC, datetime, timedelta

import pytest

from app.ai.prompts import alert_input
from app.detection import host_rules
from app.detection.base import Event
from app.detection.engine import run_rules
from app.ingest.schema import _DNS_NAME
from app.models.enums import EventCategory, EventOutcome, Severity
from app.models.security import Alert, SecurityEvent

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


def _packed(n: int, **fields) -> list[Event]:
    """n events crammed into the same minute: the worst case for windowed rules."""
    return [Event(ref=i, occurred_at=T0 + timedelta(milliseconds=i), **fields) for i in range(n)]


@pytest.mark.parametrize(
    "fields",
    [
        {"category": "auth", "outcome": "failure", "username": "a", "src_ip": "203.0.113.9"},
        {
            "category": "network",
            "outcome": "denied",
            "src_ip": "203.0.113.9",
            "dst_ip": "10.0.0.5",
            "dst_port": 22,
        },
        {"category": "dns", "outcome": "success", "src_ip": "10.0.0.7", "query_name": "a.b.test"},
    ],
    ids=["auth", "network", "dns"],
)
def test_detection_is_linear_on_a_hostile_packed_upload(fields):
    # Burst rules used to rescan the whole window at every step, so 20k events in one
    # minute took ~12 s and a 100k-row upload ~5 min of worker time: a cheap DoS for anyone
    # holding the public demo login. Now it's one pass.
    events = _packed(20_000, **fields)
    start = time.perf_counter()
    run_rules(events)
    assert time.perf_counter() - start < 2.0


def test_ai_evidence_includes_host_telemetry_and_no_fake_ip():
    alert = Alert(
        rule_id="WIN-001",
        title="t",
        severity=Severity.high,
        first_seen=T0,
        last_seen=T0,
        event_count=1,
        techniques=["T1059.001"],
        details={},
    )
    event = SecurityEvent(
        occurred_at=T0,
        category=EventCategory.process,
        outcome=EventOutcome.success,
        event_code=4688,
        host="WS-07",
        username="jdoe",
        src_ip=None,
        process_name="powershell.exe",
        parent_process="winword.exe",
        command_line="powershell -nop -w hidden -enc AAAA",
    )
    data = alert_input(alert, [event])
    shown = data["evidence_events"][0]
    assert shown["command_line"].startswith("powershell -nop")
    assert shown["parent_process"] == "winword.exe"
    assert shown["host"] == "WS-07"
    assert "src_ip" not in shown  # was the string "None"
    assert data["alert"]["attack_techniques"] == ["T1059.001"]

    dns_event = SecurityEvent(
        occurred_at=T0,
        category=EventCategory.dns,
        outcome=EventOutcome.success,
        src_ip="10.0.0.7",
        query_name="x1.cdn-sync.example",
        query_type="TXT",
        response_code="NOERROR",
    )
    shown = alert_input(alert, [dns_event])["evidence_events"][0]
    assert shown["query_name"] == "x1.cdn-sync.example" and shown["query_type"] == "TXT"


def test_unknown_stored_technique_is_skipped_not_a_500(caplog):
    alert = Alert(techniques=["T1110.001", "T9999.999"])
    assert [t["id"] for t in alert.attack_techniques] == ["T1110.001"]
    assert "T9999.999" in caplog.text


@pytest.mark.parametrize(
    "value",
    [
        "a" * 8000,
        ("a-" * 4000) + "!",
        ("a." * 4000) + "-",
        ("a" * 63 + ".") * 120 + "!",
    ],
)
def test_dns_name_validation_has_no_catastrophic_backtracking(value):
    start = time.perf_counter()
    _DNS_NAME.match(value)
    assert time.perf_counter() - start < 0.1


@pytest.mark.parametrize(
    "cmd",
    [
        "powershell " + "-e " * 3000 + "!",
        "powershell -enc " + "A" * 8000 + "!",
        "powershell " + "-w " * 3000,
        "powershell " + "-ex " * 2000 + "bypas",
    ],
)
def test_powershell_patterns_are_fast_on_long_hostile_command_lines(cmd):
    patterns = [host_rules._ENCODED, *host_rules._PS_INDICATORS.values()]
    start = time.perf_counter()
    for p in patterns:
        p.search(cmd)
    assert time.perf_counter() - start < 0.1
