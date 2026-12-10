"""Audit log: security-relevant actions are recorded, the log is admin-only, and the
database refuses to edit or delete entries."""

import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.core.config import get_settings
from app.models import AuditLog
from app.models.enums import Role
from tests.conftest import PASSWORD

API = "/api/v1"


def entries(db, action: str | None = None) -> list[AuditLog]:
    db.expire_all()
    query = select(AuditLog).order_by(AuditLog.occurred_at)
    if action:
        query = query.where(AuditLog.action == action)
    return list(db.scalars(query).all())


def test_sign_in_outcomes_are_recorded_without_the_password(client, make_user, db, monkeypatch):
    make_user("pat@example.com", Role.analyst)
    monkeypatch.setattr(get_settings(), "login_max_failures_per_account", 2)

    client.post(f"{API}/auth/login", json={"email": "nobody@example.com", "password": "Guess-1"})
    client.post(f"{API}/auth/login", json={"email": "pat@example.com", "password": "Wrong-pass-1"})
    assert (
        client.post(
            f"{API}/auth/login", json={"email": "pat@example.com", "password": PASSWORD}
        ).status_code
        == 200
    )
    client.post(f"{API}/auth/logout")

    failed = entries(db, "auth.login_failed")
    assert [e.actor_email for e in failed] == ["nobody@example.com", "pat@example.com"]
    assert failed[0].actor_id is None  # unknown email: no account to point to
    assert all(e.details == {"reason": "invalid_credentials"} for e in failed)
    ok = entries(db, "auth.login_succeeded")
    assert len(ok) == 1 and ok[0].actor_email == "pat@example.com" and ok[0].actor_id
    assert ok[0].ip == "testclient"  # the client's address is kept
    assert len(entries(db, "auth.logout")) == 1

    # Lockout: two more failures (sign-in success reset the count) reach the limit, so the
    # next attempt is blocked and recorded.
    for guess in ("Wrong-2", "Wrong-3"):
        client.post(f"{API}/auth/login", json={"email": "pat@example.com", "password": guess})
    blocked = client.post(f"{API}/auth/login", json={"email": "pat@example.com", "password": "x"})
    assert blocked.status_code == 429
    assert [e.actor_email for e in entries(db, "auth.login_blocked")] == ["pat@example.com"]

    everything = json.dumps([e.details for e in entries(db)])
    for secret in (PASSWORD, "Wrong-pass-1", "Guess-1"):
        assert secret not in everything


def test_admin_account_changes_record_who_did_what(client, make_user, login, db):
    admin = make_user("admin@example.com", Role.admin)
    target = make_user("viewer@example.com", Role.viewer)
    login("admin@example.com")
    assert client.patch(f"{API}/users/{target.id}", json={"role": "analyst"}).status_code == 200
    assert client.patch(f"{API}/users/{target.id}", json={"is_active": False}).status_code == 200
    # A request that changes nothing records nothing.
    assert client.patch(f"{API}/users/{target.id}", json={"is_active": False}).status_code == 200

    role = entries(db, "user.role_changed")
    assert len(role) == 1
    assert role[0].actor_id == admin.id and role[0].target_id == str(target.id)
    assert role[0].details == {"email": "viewer@example.com", "from": "viewer", "to": "analyst"}
    assert len(entries(db, "user.deactivated")) == 1


def test_password_change_attempts_are_recorded(analyst_client, db):
    bad = analyst_client.post(
        f"{API}/users/me/password",
        json={"current_password": "not-it-123", "new_password": "NewPassword-2026"},
    )
    assert bad.status_code == 401
    good = analyst_client.post(
        f"{API}/users/me/password",
        json={"current_password": PASSWORD, "new_password": "NewPassword-2026"},
    )
    assert good.status_code == 204
    assert len(entries(db, "user.password_change_failed")) == 1
    assert len(entries(db, "user.password_changed")) == 1


def test_uploads_are_recorded_whether_accepted_or_rejected(analyst_client, db):
    csv = (
        "timestamp,category,action,outcome,src_ip,username\n"
        "2026-12-01T10:00:00Z,auth,login,failure,203.0.113.9,pat\n"
    )
    ok = analyst_client.post(f"{API}/uploads", files={"file": ("auth.csv", csv.encode())})
    assert ok.status_code == 201
    bad = analyst_client.post(f"{API}/uploads", files={"file": ("tool.exe", b"MZ\x90\x00")})
    assert bad.status_code >= 400

    [ingested] = entries(db, "upload.ingested")
    assert ingested.target_id == ok.json()["id"]
    assert ingested.details["filename"] == "auth.csv" and ingested.details["rows"] == 1
    [rejected] = entries(db, "upload.rejected")
    assert rejected.details["filename"] == "tool.exe" and rejected.details["reason"]


def test_audit_log_is_admin_only_and_filterable(client, make_user, login, db):
    make_user("admin@example.com", Role.admin)
    make_user("analyst@example.com", Role.analyst)
    login("analyst@example.com")
    assert client.get(f"{API}/audit-logs").status_code == 403
    client.post(f"{API}/auth/logout")

    login("admin@example.com")
    page = client.get(f"{API}/audit-logs").json()
    actions = [i["action"] for i in page["items"]]
    assert actions[:2] == ["auth.login_succeeded", "auth.logout"]  # newest first
    assert page["total"] == 3

    only = client.get(
        f"{API}/audit-logs", params={"actor": "ANALYST@example.com", "action": "auth.logout"}
    ).json()
    assert only["total"] == 1 and only["items"][0]["actor_email"] == "analyst@example.com"
    assert "auth.login_failed" in client.get(f"{API}/audit-logs/actions").json()


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_logs SET action = 'edited'", "DELETE FROM audit_logs"],
    ids=["update", "delete"],
)
def test_the_database_refuses_to_edit_or_delete_audit_entries(analyst_client, db, statement):
    assert entries(db)  # the analyst's sign-in
    with pytest.raises(DBAPIError, match="append-only"):
        db.execute(text(statement))
    db.rollback()
    assert entries(db)[0].action == "auth.login_succeeded"
