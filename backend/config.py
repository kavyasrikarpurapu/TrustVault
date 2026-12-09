"""Application configuration for TrustVault."""

import os
import socket
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

load_dotenv(BACKEND_DIR / ".env")


def _normalize_database_url(raw_url: str) -> str:
    """Normalize PostgreSQL URLs for SQLAlchemy + psycopg3 compatibility."""
    if not raw_url:
        return ""
    if raw_url.startswith("postgres://"):
        normalized = "postgresql+psycopg://" + raw_url[len("postgres://") :]
    elif raw_url.startswith("postgresql://") and "+psycopg" not in raw_url:
        normalized = "postgresql+psycopg://" + raw_url[len("postgresql://") :]
    else:
        normalized = raw_url

    # Fallback DNS resolution when local network DNS refuses cloud DB CNAME lookups
    try:
        parsed = urlparse(normalized)
        host = parsed.hostname
        qs = parse_qs(parsed.query)
        if host and "hostaddr" not in qs:
            try:
                socket.getaddrinfo(host, parsed.port or 5432)
            except socket.gaierror:
                import dns.resolver  # optional fallback via public resolvers

                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
                resolver.lifetime = 5.0
                answers = None
                for use_tcp in (False, False, True):
                    try:
                        answers = resolver.resolve(host, "A", tcp=use_tcp)
                        break
                    except Exception:
                        continue
                if answers:
                    ipv4 = str(answers[0])
                    new_query = f"{parsed.query}&hostaddr={ipv4}" if parsed.query else f"hostaddr={ipv4}"
                    normalized = urlunparse(parsed._replace(query=new_query))
    except Exception:
        pass

    return normalized


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    """Base configuration loaded from environment variables."""

    FLASK_ENV = os.getenv("FLASK_ENV", "development")
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-insecure-key-change-in-production")

    SQLALCHEMY_DATABASE_URI = _normalize_database_url(
        os.getenv("DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/trustvault")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 120,
        "connect_args": {
            "keepalives": 1,
            "keepalives_idle": 30,
            "keepalives_interval": 10,
            "keepalives_count": 5,
        },
    }

    # Cookie & session security
    SESSION_COOKIE_NAME = "trustvault_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "Lax")
    SESSION_COOKIE_SECURE = _parse_bool(
        os.getenv("SESSION_COOKIE_SECURE"),
        default=(FLASK_ENV == "production"),
    )
    SESSION_LIFETIME_MINUTES = int(os.getenv("SESSION_LIFETIME_MINUTES", "60"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_LIFETIME_MINUTES)

    # CSRF protection (Flask-WTF)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_CHECK_DEFAULT = True
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_HEADERS = ["X-CSRFToken", "X-CSRF-Token"]
    WTF_CSRF_SSL_STRICT = _parse_bool(os.getenv("WTF_CSRF_SSL_STRICT"), default=False)

    # CORS
    FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")

    # Upload limits & private storage
    MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024)))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_BYTES + (512 * 1024)  # Allow multipart form overhead
    STORAGE_BACKEND = os.getenv("STORAGE_BACKEND", "local_private").strip().lower()
    LOCAL_STORAGE_PATH = os.getenv(
        "LOCAL_STORAGE_PATH",
        str(BACKEND_DIR / "private_storage"),
    )
    S3_BUCKET_NAME = os.getenv("S3_BUCKET_NAME", "")
    S3_ENDPOINT_URL = os.getenv("S3_ENDPOINT_URL", "")
    S3_REGION = os.getenv("S3_REGION", "auto")
    S3_ACCESS_KEY_ID = os.getenv("S3_ACCESS_KEY_ID", "")
    S3_SECRET_ACCESS_KEY = os.getenv("S3_SECRET_ACCESS_KEY", "")

    # Private Supabase Storage (backend-only service role key; never exposed to React)
    SUPABASE_URL = os.getenv("SUPABASE_URL", "").strip()
    SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "trustvault-documents").strip() or "trustvault-documents"

    # Tamper-evident audit log anchoring
    AUDIT_ANCHOR_MODE = os.getenv("AUDIT_ANCHOR_MODE", "local_file").strip().lower()
    AUDIT_ANCHOR_PATH = os.getenv(
        "AUDIT_ANCHOR_PATH",
        str(BACKEND_DIR / "audit_anchors" / "anchors.jsonl"),
    )
    AUDIT_ANCHOR_HMAC_KEY = os.getenv(
        "AUDIT_ANCHOR_HMAC_KEY",
        "dev-only-audit-hmac-key-change-in-production",
    )
    AUDIT_ANCHOR_WEBHOOK_URL = os.getenv("AUDIT_ANCHOR_WEBHOOK_URL", "")
    AUDIT_ANCHOR_INTERVAL_EVENTS = int(os.getenv("AUDIT_ANCHOR_INTERVAL_EVENTS", "5"))

    # Brute-force protection (DB-backed)
    AUTH_RATE_LIMIT_MAX_ATTEMPTS = int(os.getenv("AUTH_RATE_LIMIT_MAX_ATTEMPTS", "5"))
    AUTH_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "300"))

    # Migrations directory at TrustVault/migrations
    MIGRATIONS_DIR = str(PROJECT_ROOT / "migrations")


class TestingConfig(Config):
    """Configuration for automated security and integration tests."""

    TESTING = True
    FLASK_ENV = "testing"
    SECRET_KEY = "testing-secret-key-for-automated-pytest-suite"
    SQLALCHEMY_DATABASE_URI = _normalize_database_url(
        os.getenv("TEST_DATABASE_URL", "")
        or os.getenv("DATABASE_URL", "postgresql+psycopg://postgres:postgres@localhost:5432/trustvault_test")
    )
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = True
    WTF_CSRF_SSL_STRICT = False
    STORAGE_BACKEND = "local_private"
