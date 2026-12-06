"""Authentication, CSRF, session management, expiration, and rate-limiting tests."""

from datetime import timedelta

from app.extensions import db
from app.models import User, UserSession, utc_now
from tests.conftest import get_csrf_token, login_user, register_user


def test_register_login_logout_and_session_revocation(app, make_client):
    client = make_client()
    reg_res = register_user(client, "Alice", "alice@example.com")
    assert reg_res.status_code == 201
    user_data = reg_res.get_json()["user"]
    assert user_data["role"] == "USER"
    assert "password_hash" not in user_data

    # Duplicate email rejected
    dup_res = register_user(client, "Alice2", "ALICE@example.com")
    assert dup_res.status_code == 409

    # Login succeeds and sets HttpOnly cookie
    login_res, csrf = login_user(client, "alice@example.com")
    assert login_res.status_code == 200
    set_cookie = login_res.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.get_json()["user"]["email"] == "alice@example.com"

    # Capture session cookie before logout and verify replay fails after logout
    saved_cookie = client.get_cookie("trustvault_session")
    assert saved_cookie is not None

    logout_res = client.post("/api/auth/logout", headers={"X-CSRFToken": csrf})
    assert logout_res.status_code == 200
    assert client.get("/api/auth/me").status_code == 401

    # Replay stolen pre-logout cookie on fresh client -> rejected because UserSession is revoked in DB
    replay_client = make_client()
    replay_client.set_cookie(saved_cookie.key, saved_cookie.value, domain=saved_cookie.domain)
    assert replay_client.get("/api/auth/me").status_code == 401


def test_role_escalation_on_registration_blocked(make_client):
    client = make_client()
    csrf = get_csrf_token(client)
    res = client.post(
        "/api/auth/register",
        json={
            "username": "Attacker",
            "email": "attacker@example.com",
            "password": "StrongPassword1",
            "confirm_password": "StrongPassword1",
            "role": "ADMIN",
        },
        headers={"X-CSRFToken": csrf},
    )
    assert res.status_code == 201
    assert res.get_json()["user"]["role"] == "USER"


def test_expired_server_session_rejected(app, make_client):
    client = make_client()
    register_user(client, "Bob", "bob@example.com")
    login_res, _ = login_user(client, "bob@example.com")
    assert login_res.status_code == 200

    with app.app_context():
        user = User.query.filter_by(email="bob@example.com").first()
        srv_sess = UserSession.query.filter_by(user_id=user.id).first()
        srv_sess.expires_at = utc_now() - timedelta(minutes=5)
        db.session.commit()

    assert client.get("/api/auth/me").status_code == 401


def test_invalid_credentials_and_brute_force_lockout(make_client):
    client = make_client()
    register_user(client, "Carol", "carol@example.com")

    for _ in range(5):
        res, _ = login_user(client, "carol@example.com", password="WrongPassword1")
        assert res.status_code == 401

    # 6th attempt within window must be rate-limited
    blocked_res, _ = login_user(client, "carol@example.com", password="StrongPass123")
    assert blocked_res.status_code == 429


def test_csrf_required_on_mutating_endpoints(make_client):
    client = make_client()
    # Missing X-CSRFToken header on POST /api/auth/register
    res = client.post(
        "/api/auth/register",
        json={
            "username": "NoCsrf",
            "email": "nocsrf@example.com",
            "password": "StrongPassword1",
        },
    )
    assert res.status_code == 400
    assert "CSRF" in res.get_json()["error"]
