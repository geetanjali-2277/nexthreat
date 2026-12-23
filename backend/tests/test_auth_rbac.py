from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy import select

from app.models import AuditLog
from app.security.passwords import hash_password
from app.security.rate_limit import scan_limiter
from app.security.tokens import create_access_token
from tests.conftest import TEST_SECRET, bearer, make_user

GOOD_PASSWORD = "correct horse battery staple"


def login(c, username, password):
    return c.post("/api/v1/auth/login", data={"username": username, "password": password})


@pytest.fixture()
def sam(db_session_factory):
    """A real viewer account with a real Argon2 hash."""
    return make_user(db_session_factory, "sam", "viewer", password_hash=hash_password(GOOD_PASSWORD))


def audit_actions(factory):
    with factory() as db:
        return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.id))]


# ---------- no token ----------
PROTECTED = [
    ("get", "/api/v1/auth/me"), ("get", "/api/v1/devices"), ("get", "/api/v1/devices/1"),
    ("get", "/api/v1/scans"), ("get", "/api/v1/scans/1"), ("post", "/api/v1/scans"),
    ("get", "/api/v1/alerts"), ("get", "/api/v1/alerts/1"), ("patch", "/api/v1/alerts/1"),
    ("get", "/api/v1/networks"), ("post", "/api/v1/networks"), ("delete", "/api/v1/networks/1"),
    ("get", "/api/v1/users"), ("post", "/api/v1/users"), ("patch", "/api/v1/users/1"),
    ("get", "/api/v1/dashboard/summary"),
]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_no_token_is_401(anon_client, method, path):
    r = getattr(anon_client, method)(path)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_health_and_login_are_public(anon_client):
    assert anon_client.get("/health").status_code == 200
    assert login(anon_client, "nobody", "whatever").status_code == 401     # reachable, just refused


# ---------- bad tokens ----------
def claims(sub="1", minutes=5):
    now = datetime.now(timezone.utc)
    return {"sub": sub, "iat": now, "exp": now + timedelta(minutes=minutes)}


def bad_tokens(user_id):
    return {
        "garbage": "not.a.token",
        "expired": create_access_token(user_id, expires_minutes=-1),
        "wrong secret": jwt.encode(claims(str(user_id)), "some-other-secret-some-other-secret-1234", algorithm="HS256"),
        "alg none": jwt.encode(claims(str(user_id)), key=None, algorithm="none"),
        "no expiry": jwt.encode({"sub": str(user_id)}, TEST_SECRET, algorithm="HS256"),
        "no subject": jwt.encode({"exp": datetime.now(timezone.utc) + timedelta(minutes=5)}, TEST_SECRET, algorithm="HS256"),
        "non-numeric subject": jwt.encode(claims("abc"), TEST_SECRET, algorithm="HS256"),
    }


@pytest.mark.parametrize("kind", ["garbage", "expired", "wrong secret", "alg none", "no expiry",
                                  "no subject", "non-numeric subject"])
def test_bad_tokens_are_401(anon_client, db_session_factory, kind):
    uid = make_user(db_session_factory, "admin", "admin")
    token = bad_tokens(uid)[kind]
    r = anon_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_token_for_a_deleted_user_is_401(anon_client):
    r = anon_client.get("/api/v1/auth/me", headers=bearer(9999))
    assert r.status_code == 401


def test_token_for_a_deactivated_user_is_401(anon_client, db_session_factory):
    uid = make_user(db_session_factory, "gone", "admin", is_active=False)
    assert anon_client.get("/api/v1/auth/me", headers=bearer(uid)).status_code == 401


# ---------- login ----------
def test_login_works_and_token_is_usable(anon_client, sam):
    r = login(anon_client, "sam", GOOD_PASSWORD)
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] > 0
    me = anon_client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.status_code == 200
    assert me.json()["username"] == "sam" and me.json()["role"] == "viewer"
    assert "password_hash" not in me.json() and "password" not in me.json()


def test_username_is_not_case_sensitive(anon_client, sam):
    assert login(anon_client, "  SAM ", GOOD_PASSWORD).status_code == 200


def test_wrong_password_and_unknown_user_give_the_same_answer(anon_client, sam):
    wrong = login(anon_client, "sam", "wrong password here")
    unknown = login(anon_client, "nobody", "wrong password here")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Incorrect username or password"}


def test_deactivated_user_cannot_log_in(anon_client, db_session_factory):
    make_user(db_session_factory, "off", "viewer", password_hash=hash_password(GOOD_PASSWORD), is_active=False)
    assert login(anon_client, "off", GOOD_PASSWORD).status_code == 401


def test_wrong_password_is_throttled_after_five_tries(anon_client, sam):
    for _ in range(5):
        assert login(anon_client, "sam", "wrong password here").status_code == 401
    blocked = login(anon_client, "sam", GOOD_PASSWORD)           # even the RIGHT password is refused now
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0
    assert login(anon_client, "someone-else", "x").status_code == 401   # other accounts are not affected


def test_successful_login_resets_the_counter(anon_client, sam):
    for _ in range(4):
        login(anon_client, "sam", "wrong password here")
    assert login(anon_client, "sam", GOOD_PASSWORD).status_code == 200
    for _ in range(4):
        assert login(anon_client, "sam", "wrong password here").status_code == 401


def test_login_attempts_are_audited_without_secrets(anon_client, sam, db_session_factory):
    login(anon_client, "sam", "wrong password here")
    login(anon_client, "sam", GOOD_PASSWORD)
    assert audit_actions(db_session_factory) == ["login_failed", "login_success"]
    with db_session_factory() as db:
        for row in db.scalars(select(AuditLog)):
            text = str(row.details)
            assert "wrong password here" not in text and GOOD_PASSWORD not in text


# ---------- roles ----------
VIEWER_CAN_READ = ["/api/v1/devices", "/api/v1/scans", "/api/v1/alerts", "/api/v1/dashboard/summary",
                   "/api/v1/auth/me"]


@pytest.mark.parametrize("path", VIEWER_CAN_READ)
def test_viewer_can_read(viewer_client, path):
    assert viewer_client.get(path).status_code == 200


ADMIN_ONLY = [
    ("post", "/api/v1/scans", {"target": "192.168.56.0/24", "profile": "quick"}),
    ("patch", "/api/v1/alerts/1", {"status": "resolved"}),
    ("get", "/api/v1/networks", None), ("post", "/api/v1/networks", {"cidr": "192.168.56.0/24"}),
    ("delete", "/api/v1/networks/1", None),
    ("get", "/api/v1/users", None),
    ("post", "/api/v1/users", {"username": "x" * 5, "password": GOOD_PASSWORD, "role": "admin"}),
    ("patch", "/api/v1/users/1", {"role": "admin"}),
]


@pytest.mark.parametrize("method,path,body", ADMIN_ONLY)
def test_viewer_gets_403_on_admin_routes(viewer_client, method, path, body):
    r = getattr(viewer_client, method)(path, **({"json": body} if body else {}))
    assert r.status_code == 403


def test_admin_can_use_admin_routes(client):
    assert client.get("/api/v1/networks").status_code == 200
    assert client.get("/api/v1/users").status_code == 200
    assert client.post("/api/v1/networks", json={"cidr": "192.168.56.0/24"}).status_code == 201


def test_role_change_takes_effect_immediately(client, db_session_factory):
    viewer_id = make_user(db_session_factory, "promo", "viewer")
    headers = bearer(viewer_id)
    from fastapi.testclient import TestClient

    from app.main import app
    as_promo = TestClient(app, headers=headers)
    assert as_promo.get("/api/v1/users").status_code == 403
    assert client.patch(f"/api/v1/users/{viewer_id}", json={"role": "admin"}).status_code == 200
    assert as_promo.get("/api/v1/users").status_code == 200       # same token, new role
    client.patch(f"/api/v1/users/{viewer_id}", json={"is_active": False})
    assert as_promo.get("/api/v1/users").status_code == 401       # deactivated: token stops working


# ---------- user management ----------
def test_admin_creates_a_user_who_can_log_in(client, anon_client, db_session_factory):
    r = client.post("/api/v1/users", json={"username": "Maya", "password": GOOD_PASSWORD, "role": "viewer"})
    assert r.status_code == 201
    assert r.json()["username"] == "maya" and r.json()["role"] == "viewer"
    assert "password" not in r.json() and "password_hash" not in r.json()
    assert login(anon_client, "maya", GOOD_PASSWORD).status_code == 200
    assert "user_created" in audit_actions(db_session_factory)


def test_new_users_default_to_viewer(client):
    r = client.post("/api/v1/users", json={"username": "newbie", "password": GOOD_PASSWORD})
    assert r.json()["role"] == "viewer"


def test_duplicate_username_is_409(client):
    body = {"username": "maya", "password": GOOD_PASSWORD}
    assert client.post("/api/v1/users", json=body).status_code == 201
    assert client.post("/api/v1/users", json={**body, "username": "MAYA"}).status_code == 409


@pytest.mark.parametrize("body", [
    {"username": "maya", "password": "short"},
    {"username": "maya", "password": "x" * 129},
    {"username": "ab", "password": GOOD_PASSWORD},
    {"username": "has space", "password": GOOD_PASSWORD},
    {"username": "maya", "password": GOOD_PASSWORD, "role": "superuser"},
])
def test_bad_user_input_is_422(client, body):
    assert client.post("/api/v1/users", json=body).status_code == 422


def test_admin_cannot_demote_or_deactivate_themselves(client, db_session_factory):
    me = client.get("/api/v1/auth/me").json()["id"]
    assert client.patch(f"/api/v1/users/{me}", json={"role": "viewer"}).status_code == 400
    assert client.patch(f"/api/v1/users/{me}", json={"is_active": False}).status_code == 400
    assert client.patch(f"/api/v1/users/{me}", json={"role": "admin"}).status_code == 200   # no real change


def test_user_list_never_shows_password_hashes(client):
    for u in client.get("/api/v1/users").json():
        assert "password_hash" not in u and "password" not in u


def test_patch_unknown_user_is_404(client):
    assert client.patch("/api/v1/users/9999", json={"role": "viewer"}).status_code == 404


# ---------- audit trail of sensitive actions ----------
def test_sensitive_actions_are_audited_with_the_actor(client, db_session_factory):
    client.post("/api/v1/networks", json={"cidr": "192.168.56.0/24"})
    client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "quick"})
    net_id = client.get("/api/v1/networks").json()[0]["id"]
    client.delete(f"/api/v1/networks/{net_id}")
    actions = audit_actions(db_session_factory)
    assert actions == ["network_added", "scan_started", "network_deleted"]
    with db_session_factory() as db:
        scan_row = db.scalars(select(AuditLog).where(AuditLog.action == "scan_started")).one()
        assert scan_row.actor_id is not None and scan_row.details["target"] == "192.168.56.0/24"


def test_scan_records_who_started_it(client, db_session_factory):
    from app.models import Scan
    client.post("/api/v1/networks", json={"cidr": "192.168.56.0/24"})
    client.post("/api/v1/scans", json={"target": "192.168.56.0/24", "profile": "quick"})
    with db_session_factory() as db:
        assert db.scalar(select(Scan.initiated_by_id)) is not None


def test_alert_status_change_is_audited(client, db_session_factory):
    from app.models import Alert
    with db_session_factory() as db:
        db.add(Alert(alert_type="port_scan", title="Possible Port Scan", severity="high"))
        db.commit()
    client.patch("/api/v1/alerts/1", json={"status": "resolved"})
    assert "alert_status_changed" in audit_actions(db_session_factory)


# ---------- other limits ----------
def test_starting_too_many_scans_is_throttled(client, monkeypatch):
    monkeypatch.setattr(scan_limiter, "max_events", 2)
    client.post("/api/v1/networks", json={"cidr": "192.168.56.0/24"})
    body = {"target": "192.168.56.0/24", "profile": "quick"}
    assert client.post("/api/v1/scans", json=body).status_code == 202
    assert client.post("/api/v1/scans", json=body).status_code == 202
    assert client.post("/api/v1/scans", json=body).status_code == 429


def test_refused_scans_do_not_use_up_the_scan_allowance(client, monkeypatch):
    monkeypatch.setattr(scan_limiter, "max_events", 2)
    for _ in range(5):
        assert client.post("/api/v1/scans", json={"target": "8.8.8.8"}).status_code == 400


def test_dashboard_summary_shape(client, viewer_client):
    data = viewer_client.get("/api/v1/dashboard/summary").json()
    assert set(data) == {"devices_total", "scans_total", "open_alerts_total", "open_alerts_by_severity",
                         "alerts_per_day", "recent_scans"}
    assert len(data["alerts_per_day"]) == 7
    assert set(data["open_alerts_by_severity"]) >= {"low", "medium", "high", "critical"}


def test_dashboard_counts_open_alerts(client, db_session_factory):
    from app.models import Alert
    with db_session_factory() as db:
        db.add_all([Alert(alert_type="port_scan", title="a", severity="high"),
                    Alert(alert_type="port_scan", title="b", severity="high"),
                    Alert(alert_type="suricata", title="c", severity="low", status="resolved")])
        db.commit()
    data = client.get("/api/v1/dashboard/summary").json()
    assert data["open_alerts_total"] == 2
    assert data["open_alerts_by_severity"]["high"] == 2
    assert sum(d["count"] for d in data["alerts_per_day"]) == 3