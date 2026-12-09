"""Shared pytest fixtures configured against a real PostgreSQL test database."""

import sys
from pathlib import Path

import pytest
import sqlalchemy as sa

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.extensions import db
from app.models import User
from config import TestingConfig


def _redact_uri(uri: str) -> str:
    if "@" in uri and "://" in uri:
        scheme_user, rest = uri.split("://", 1)
        creds, host_part = rest.split("@", 1)
        user = creds.split(":", 1)[0]
        return f"{scheme_user}://{user}:***@{host_part}"
    return uri


def _verify_postgres_available(uri: str) -> None:
    import time

    if not uri or not uri.startswith("postgresql"):
        pytest.fail(
            f"TrustVault security tests require a real PostgreSQL database (TEST_DATABASE_URL), got: {_redact_uri(uri)!r}"
        )
    last_exc = None
    for _ in range(3):
        engine = sa.create_engine(uri)
        try:
            with engine.connect() as conn:
                conn.execute(sa.text("SELECT 1"))
            return
        except Exception as exc:
            last_exc = exc
            time.sleep(2)
        finally:
            engine.dispose()

    pytest.fail(
        f"Could not connect to PostgreSQL test database ({_redact_uri(uri)}). "
        f"Set TEST_DATABASE_URL to a reachable PostgreSQL instance. Error: {last_exc}"
    )


@pytest.fixture(scope="session")
def pg_uri():
    uri = TestingConfig.SQLALCHEMY_DATABASE_URI
    _verify_postgres_available(uri)
    return uri


@pytest.fixture(scope="session")
def base_app(pg_uri):
    """Ensure schema exists on the isolated PostgreSQL test database."""
    flask_app = create_app(TestingConfig)
    expected_tables = {"users", "user_sessions", "documents", "document_permissions", "audit_logs", "auth_attempts"}
    with flask_app.app_context():
        existing = set(sa.inspect(db.engine).get_table_names())
        if not expected_tables.issubset(existing):
            db.create_all()
        db.session.remove()

    yield flask_app

    with flask_app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture()
def app(base_app, tmp_path):
    """Provide an isolated per-test storage/anchor directory and truncated PostgreSQL tables."""
    base_app.config.update(
        LOCAL_STORAGE_PATH=str(tmp_path / "private_storage"),
        AUDIT_ANCHOR_MODE="local_file",
        AUDIT_ANCHOR_PATH=str(tmp_path / "anchors.jsonl"),
        AUDIT_ANCHOR_INTERVAL_EVENTS=1,
        MAX_UPLOAD_BYTES=1024 * 1024,  # 1 MB for fast oversized-file testing
        AUTH_RATE_LIMIT_MAX_ATTEMPTS=5,
        AUTH_RATE_LIMIT_WINDOW_SECONDS=300,
        STORAGE_BACKEND="local_private",
    )
    with base_app.app_context():
        db.session.execute(
            sa.text(
                "TRUNCATE TABLE audit_logs, auth_attempts, document_permissions, "
                "documents, user_sessions, users RESTART IDENTITY CASCADE"
            )
        )
        db.session.commit()
        db.session.remove()

    yield base_app

    with base_app.app_context():
        db.session.remove()


@pytest.fixture()
def make_client(app):
    """Factory returning an independent test client (separate cookie jar & session)."""

    def _factory():
        return app.test_client()

    return _factory


def get_csrf_token(client) -> str:
    res = client.get("/api/auth/csrf-token")
    assert res.status_code == 200
    return res.get_json()["csrf_token"]


def register_user(client, username: str, email: str, password: str = "StrongPass123"):
    csrf = get_csrf_token(client)
    return client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        headers={"X-CSRFToken": csrf},
    )


def login_user(client, email: str, password: str = "StrongPass123"):
    csrf = get_csrf_token(client)
    res = client.post(
        "/api/auth/login",
        json={"email": email, "password": password},
        headers={"X-CSRFToken": csrf},
    )
    if res.status_code == 200:
        csrf = res.get_json()["csrf_token"]
    return res, csrf


def promote_to_admin(app, email: str) -> None:
    """Test-only helper to assign ADMIN role directly in PostgreSQL."""
    with app.app_context():
        user = User.query.filter_by(email=email.lower()).first()
        assert user is not None
        user.role = "ADMIN"
        db.session.commit()


def sample_pdf_bytes(text: str = "TrustVault Confidential") -> bytes:
    """Minimal structurally valid PDF bytes."""
    body = f"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n% {text}\n%%EOF\n"
    return body.encode("utf-8")
