"""Tamper-evident SHA-256 hash-chained audit logging and external anchoring."""

import hashlib
import hmac
import json
import os
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

import sqlalchemy as sa
from flask import current_app

from app.extensions import db
from app.models import AuditLog, utc_now

GENESIS_HASH = "0" * 64
AUDIT_ADVISORY_LOCK_KEY = 987654321

AUDIT_ACTIONS = {
    "USER_REGISTERED",
    "LOGIN",
    "LOGOUT",
    "DOCUMENT_UPLOADED",
    "DOCUMENT_VIEWED",
    "DOCUMENT_DOWNLOADED",
    "DOCUMENT_SHARED",
    "DOCUMENT_REVOKED",
    "DOCUMENT_DELETED",
    "LOGIN_FAILED",
    "ACCESS_DENIED",
    "PERMISSION_DENIED",
    "CSRF_FAILED",
    "UPLOAD_REJECTED",
    "SESSION_INVALID",
}


def _normalize_timestamp(ts: datetime) -> datetime:
    """Ensure UTC timezone-aware timestamp with microsecond precision."""
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _format_timestamp_iso(ts: datetime) -> str:
    """Format timestamp deterministically for canonical hashing."""
    return _normalize_timestamp(ts).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _serialize_details(details: dict | str | None) -> str | None:
    """Serialize event details into deterministic canonical JSON string."""
    if details is None:
        return None
    if isinstance(details, str):
        return details
    return json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_audit_hash(
    *,
    audit_id: int,
    actor_id: uuid.UUID | str | None,
    action: str,
    status: str,
    document_id: uuid.UUID | str | None,
    details: str | None,
    timestamp: datetime,
    previous_hash: str,
) -> str:
    """Compute SHA-256 hash over canonical immutable fields and previous_hash."""
    payload = {
        "id": int(audit_id),
        "actor_id": str(actor_id) if actor_id else None,
        "action": action,
        "status": status,
        "document_id": str(document_id) if document_id else None,
        "details": details,
        "timestamp": _format_timestamp_iso(timestamp),
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sign_anchor(audit_id: int, current_hash: str, timestamp_iso: str) -> str:
    """Compute HMAC-SHA256 signature for an external anchor checkpoint."""
    secret = current_app.config.get("AUDIT_ANCHOR_HMAC_KEY", "").encode("utf-8")
    message = f"{audit_id}:{current_hash}:{timestamp_iso}".encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _emit_external_anchor(entry: AuditLog) -> None:
    """Persist a periodic HMAC-signed checkpoint outside the PostgreSQL audit_logs table."""
    mode = current_app.config.get("AUDIT_ANCHOR_MODE", "local_file")
    if mode == "disabled":
        return

    ts_iso = _format_timestamp_iso(entry.timestamp)
    anchor_record = {
        "audit_id": entry.id,
        "current_hash": entry.current_hash,
        "timestamp": ts_iso,
        "hmac": _sign_anchor(entry.id, entry.current_hash, ts_iso),
    }

    if mode == "local_file":
        anchor_path = Path(current_app.config["AUDIT_ANCHOR_PATH"])
        anchor_path.parent.mkdir(parents=True, exist_ok=True)
        with open(anchor_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(anchor_record, sort_keys=True) + "\n")
    elif mode == "webhook":
        webhook_url = current_app.config.get("AUDIT_ANCHOR_WEBHOOK_URL", "")
        if webhook_url:
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(anchor_record).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=2.0)
            except Exception as exc:  # pragma: no cover - non-fatal external telemetry
                current_app.logger.warning("Audit webhook anchoring failed: %s", exc)


def _load_external_anchors() -> list[dict]:
    """Load locally persisted anchor records if local_file mode is enabled."""
    mode = current_app.config.get("AUDIT_ANCHOR_MODE", "local_file")
    if mode != "local_file":
        return []
    anchor_path = Path(current_app.config["AUDIT_ANCHOR_PATH"])
    if not anchor_path.exists():
        return []
    anchors: list[dict] = []
    with open(anchor_path, "r", encoding="utf-8") as fh:
        for line_num, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                anchors.append(json.loads(stripped))
            except json.JSONDecodeError:
                anchors.append({"corrupted_line": line_num})
    return anchors


def _acquire_audit_chain_lock() -> None:
    """Serialize concurrent audit writes across database sessions."""
    bind = db.session.get_bind()
    dialect_name = bind.dialect.name if bind else ""
    if dialect_name == "postgresql":
        db.session.execute(
            sa.text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": AUDIT_ADVISORY_LOCK_KEY},
        )


def record_audit_event(
    *,
    actor_id: uuid.UUID | str | None,
    action: str,
    status: str = "SUCCESS",
    document_id: uuid.UUID | str | None = None,
    details: dict | str | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append exactly one hash-chained audit record inside the current DB transaction.

    Set commit=True for standalone security events (e.g. failed login / denied access)
    that must persist even when the main request returns 401/403/404.
    """
    if action not in AUDIT_ACTIONS:
        raise ValueError(f"Unsupported audit action: {action}")
    if status not in {"SUCCESS", "FAILURE"}:
        raise ValueError(f"Unsupported audit status: {status}")

    _acquire_audit_chain_lock()

    last_entry = (
        db.session.query(AuditLog)
        .populate_existing()
        .order_by(AuditLog.id.desc())
        .first()
    )
    if last_entry is None:
        next_id = 1
        previous_hash = GENESIS_HASH
        now_ts = utc_now()
    else:
        next_id = int(last_entry.id) + 1
        previous_hash = last_entry.current_hash
        last_ts = _normalize_timestamp(last_entry.timestamp)
        now_ts = utc_now()
        # Keep timestamps monotonic under the chain lock to prevent clock-jitter false reordering
        if now_ts < last_ts:
            now_ts = last_ts

    actor_uuid = uuid.UUID(str(actor_id)) if actor_id else None
    doc_uuid = uuid.UUID(str(document_id)) if document_id else None
    details_str = _serialize_details(details)

    current_hash = compute_audit_hash(
        audit_id=next_id,
        actor_id=actor_uuid,
        action=action,
        status=status,
        document_id=doc_uuid,
        details=details_str,
        timestamp=now_ts,
        previous_hash=previous_hash,
    )

    entry = AuditLog(
        id=next_id,
        actor_id=actor_uuid,
        action=action,
        status=status,
        document_id=doc_uuid,
        details=details_str,
        timestamp=now_ts,
        previous_hash=previous_hash,
        current_hash=current_hash,
    )
    db.session.add(entry)
    db.session.flush()

    if commit:
        db.session.commit()

    interval = max(1, int(current_app.config.get("AUDIT_ANCHOR_INTERVAL_EVENTS", 5)))
    if next_id % interval == 0:
        _emit_external_anchor(entry)

    return entry


def verify_audit_chain() -> dict:
    """Verify full integrity of the audit chain and any recorded external anchors.

    Detects:
    - Modification of any hashed field or hash value
    - Deletion of first, middle, or anchored tail rows
    - Insertion of unchained rows
    - Reordering of rows (via sequence continuity, timestamp monotonicity, and hash linkage)
    """
    entries = db.session.query(AuditLog).order_by(AuditLog.id.asc()).all()
    errors: list[dict] = []

    expected_id = 1
    expected_prev_hash = GENESIS_HASH
    prev_timestamp: datetime | None = None
    entry_by_id: dict[int, AuditLog] = {}

    for entry in entries:
        entry_by_id[int(entry.id)] = entry

        if int(entry.id) != expected_id:
            errors.append(
                {
                    "audit_id": entry.id,
                    "reason": f"Sequence gap or reordering detected: expected id {expected_id}, found {entry.id}",
                }
            )
            expected_id = int(entry.id)

        if entry.previous_hash != expected_prev_hash:
            errors.append(
                {
                    "audit_id": entry.id,
                    "reason": "previous_hash mismatch (broken chain link or reordered/deleted entry)",
                }
            )

        entry_ts = _normalize_timestamp(entry.timestamp)
        if prev_timestamp is not None and entry_ts < prev_timestamp:
            errors.append(
                {
                    "audit_id": entry.id,
                    "reason": "Timestamp decreased relative to prior audit record (possible reordering)",
                }
            )

        recomputed_hash = compute_audit_hash(
            audit_id=int(entry.id),
            actor_id=entry.actor_id,
            action=entry.action,
            status=entry.status,
            document_id=entry.document_id,
            details=entry.details,
            timestamp=entry_ts,
            previous_hash=entry.previous_hash,
        )

        if entry.current_hash != recomputed_hash:
            errors.append(
                {
                    "audit_id": entry.id,
                    "reason": "current_hash verification failed (record fields were tampered with)",
                }
            )

        expected_id += 1
        expected_prev_hash = entry.current_hash
        prev_timestamp = entry_ts

    # Verify external anchors against database records (catches tail truncation & full-chain rewrites)
    anchors = _load_external_anchors()
    anchor_status = "UNCONFIGURED" if not anchors else "VALID"
    max_db_id = max(entry_by_id.keys()) if entry_by_id else 0

    for anchor in anchors:
        if "corrupted_line" in anchor:
            anchor_status = "INVALID"
            errors.append(
                {
                    "audit_id": None,
                    "reason": f"External anchor file corrupted at line {anchor['corrupted_line']}",
                }
            )
            continue

        a_id = int(anchor["audit_id"])
        expected_hmac = _sign_anchor(a_id, anchor["current_hash"], anchor["timestamp"])
        if not hmac.compare_digest(anchor.get("hmac", ""), expected_hmac):
            anchor_status = "INVALID"
            errors.append(
                {
                    "audit_id": a_id,
                    "reason": "External anchor HMAC verification failed",
                }
            )
            continue

        if a_id > max_db_id:
            anchor_status = "INVALID"
            errors.append(
                {
                    "audit_id": a_id,
                    "reason": f"Tail truncation detected: anchor references audit_id {a_id}, but max DB id is {max_db_id}",
                }
            )
            continue

        db_entry = entry_by_id.get(a_id)
        if db_entry is None or db_entry.current_hash != anchor["current_hash"]:
            anchor_status = "INVALID"
            errors.append(
                {
                    "audit_id": a_id,
                    "reason": "External anchor hash mismatch against database audit record",
                }
            )

    return {
        "valid": len(errors) == 0,
        "total_records": len(entries),
        "latest_hash": entries[-1].current_hash if entries else GENESIS_HASH,
        "anchor_count": len(anchors),
        "anchor_status": anchor_status,
        "errors": errors,
    }
