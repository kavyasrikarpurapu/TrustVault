"""Security utilities: input validation, filename sanitization, content verification, and rate limiting."""

import hashlib
import io
import os
import re
import secrets
import uuid
import zipfile
from datetime import timedelta

from email_validator import EmailNotValidError, validate_email
from flask import current_app, request
from PIL import Image, UnidentifiedImageError
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models import AuthAttempt, utc_now

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\- ]{3,50}$")

# Strict allowlist mapping extension -> expected MIME types
ALLOWED_FILE_TYPES: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "text/plain"},
    ".docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
}

CANONICAL_MIME_BY_EXT: dict[str, str] = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
}


def normalize_email(email: str) -> str:
    """Normalize email to lowercase stripped form."""
    return (email or "").strip().lower()


def validate_email_address(email: str) -> tuple[bool, str]:
    """Validate email syntax strictly without DNS network dependency."""
    normalized = normalize_email(email)
    if not normalized or len(normalized) > 255:
        return False, "A valid email address is required."
    try:
        info = validate_email(normalized, check_deliverability=False)
        return True, info.normalized.lower()
    except EmailNotValidError:
        return False, "Invalid email address format."


def validate_username(username: str) -> tuple[bool, str]:
    """Validate username length and safe character set."""
    cleaned = (username or "").strip()
    if not USERNAME_RE.match(cleaned):
        return (
            False,
            "Username must be 3-50 characters and contain only letters, numbers, spaces, dots, hyphens, or underscores.",
        )
    return True, cleaned


def validate_password_strength(password: str) -> tuple[bool, str | None]:
    """Enforce baseline password complexity requirements."""
    if not isinstance(password, str):
        return False, "Password is required."
    if len(password) < 8 or len(password) > 128:
        return False, "Password must be between 8 and 128 characters."
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    if not (has_upper and has_lower and has_digit):
        return (
            False,
            "Password must include at least one uppercase letter, one lowercase letter, and one digit.",
        )
    return True, None


def parse_uuid(value: str | uuid.UUID | None) -> uuid.UUID | None:
    """Safely parse a string into a UUID object without raising on invalid input."""
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value).strip())
    except (ValueError, AttributeError, TypeError):
        return None


def hash_session_token(raw_token: str) -> str:
    """Hash an opaque session token with SHA-256 before database storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    """Generate a cryptographically secure URL-safe session token."""
    return secrets.token_urlsafe(32)


def get_client_ip() -> str:
    """Extract client IP safely for auditing and rate limiting."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        ip = forwarded.split(",")[0].strip()
    else:
        ip = request.remote_addr or "unknown"
    return ip[:64]


def sanitize_filename(raw_filename: str) -> tuple[bool, str, str]:
    """Sanitize uploaded filename and validate extension against allowlist.

    Returns (is_valid, sanitized_filename_or_error, extension).
    """
    if not raw_filename or "\x00" in raw_filename:
        return False, "Invalid filename.", ""

    # Strip directory components across both POSIX and Windows separators
    base = raw_filename.replace("\\", "/").split("/")[-1]
    safe = secure_filename(base)
    if not safe or safe.startswith("."):
        return False, "Invalid or empty filename after sanitization.", ""

    _, ext = os.path.splitext(safe)
    ext = ext.lower()
    if ext not in ALLOWED_FILE_TYPES:
        allowed_list = ", ".join(sorted(ALLOWED_FILE_TYPES.keys()))
        return False, f"File extension '{ext or 'none'}' is not permitted. Allowed: {allowed_list}", ""

    if len(safe) > 200:
        stem = safe[: 200 - len(ext)]
        safe = f"{stem}{ext}"

    return True, safe, ext


def validate_file_content(file_bytes: bytes, ext: str, max_bytes: int) -> tuple[bool, str, str]:
    """Verify file size, magic bytes, and structural integrity independently of client MIME headers.

    Returns (is_valid, verified_mime_or_error, sha256_hex).
    """
    if not file_bytes:
        return False, "Uploaded file is empty.", ""

    if len(file_bytes) > max_bytes:
        return False, f"File exceeds maximum allowed size of {max_bytes} bytes.", ""

    sha256_hex = hashlib.sha256(file_bytes).hexdigest()

    if ext == ".pdf":
        # PDF specification allows leading whitespace/BOM before %PDF- within first 1024 bytes
        header = file_bytes[:1024]
        if b"%PDF-" not in header or b"%%EOF" not in file_bytes[-2048:]:
            return False, "File content does not match a valid PDF structure.", ""
        return True, CANONICAL_MIME_BY_EXT[ext], sha256_hex

    if ext in {".png", ".jpg", ".jpeg"}:
        if ext == ".png" and not file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            return False, "File header does not match PNG signature.", ""
        if ext in {".jpg", ".jpeg"} and not file_bytes.startswith(b"\xff\xd8\xff"):
            return False, "File header does not match JPEG signature.", ""
        try:
            with Image.open(io.BytesIO(file_bytes)) as img:
                img.verify()
                detected_format = (img.format or "").upper()
            expected_formats = {"PNG"} if ext == ".png" else {"JPEG"}
            if detected_format not in expected_formats:
                return False, "Image format mismatch.", ""
        except (UnidentifiedImageError, OSError, ValueError):
            return False, "Corrupted or invalid image content.", ""
        return True, CANONICAL_MIME_BY_EXT[ext], sha256_hex

    if ext in {".txt", ".csv"}:
        if b"\x00" in file_bytes:
            return False, "Binary NUL bytes are not allowed in text documents.", ""
        try:
            file_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return False, "Text file must be valid UTF-8.", ""
        return True, CANONICAL_MIME_BY_EXT[ext], sha256_hex

    if ext == ".docx":
        if not file_bytes.startswith(b"PK\x03\x04"):
            return False, "File header does not match DOCX archive signature.", ""
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                names = set(zf.namelist())
                if "word/document.xml" not in names or "[Content_Types].xml" not in names:
                    return False, "Archive is missing required DOCX structure.", ""
                # Guard against zip bombs via uncompressed size check
                total_uncompressed = sum(info.file_size for info in zf.infolist())
                if total_uncompressed > max_bytes * 10:
                    return False, "DOCX uncompressed content exceeds safety limits.", ""
        except zipfile.BadZipFile:
            return False, "Invalid or corrupted DOCX archive.", ""
        return True, CANONICAL_MIME_BY_EXT[ext], sha256_hex

    return False, "Unsupported file type.", ""


def check_and_record_auth_rate_limit(scope_key: str, record_attempt: bool = False) -> tuple[bool, int]:
    """Check DB-backed sliding window rate limit for auth endpoints.

    Returns (is_allowed, remaining_seconds_if_blocked).
    """
    max_attempts = current_app.config.get("AUTH_RATE_LIMIT_MAX_ATTEMPTS", 5)
    window_seconds = current_app.config.get("AUTH_RATE_LIMIT_WINDOW_SECONDS", 300)
    now = utc_now()
    cutoff = now - timedelta(seconds=window_seconds)

    # Clean expired records for this scope to keep table compact
    AuthAttempt.query.filter(
        AuthAttempt.scope_key == scope_key,
        AuthAttempt.attempted_at < cutoff,
    ).delete(synchronize_session=False)

    recent_attempts = (
        AuthAttempt.query.filter(
            AuthAttempt.scope_key == scope_key,
            AuthAttempt.attempted_at >= cutoff,
        )
        .order_by(AuthAttempt.attempted_at.asc())
        .all()
    )

    if len(recent_attempts) >= max_attempts:
        oldest = recent_attempts[0].attempted_at
        if oldest.tzinfo is None:
            from datetime import timezone

            oldest = oldest.replace(tzinfo=timezone.utc)
        retry_after = max(1, int((oldest + timedelta(seconds=window_seconds) - now).total_seconds()))
        return False, retry_after

    if record_attempt:
        db.session.add(AuthAttempt(scope_key=scope_key, attempted_at=now))
        db.session.flush()

    return True, 0


def clear_auth_rate_limit(scope_key: str) -> None:
    """Clear failed login attempts after a successful login."""
    AuthAttempt.query.filter(AuthAttempt.scope_key == scope_key).delete(synchronize_session=False)
