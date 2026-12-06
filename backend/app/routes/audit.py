"""Tamper-evident audit trail inspection and verification endpoints (read-only)."""

from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
import sqlalchemy as sa

from app.extensions import db
from app.models import AuditLog, Document
from app.services.audit_service import record_audit_event, verify_audit_chain
from app.services.authorization import OP_AUDIT_DOC, AuthorizationError, authorize_document_access
from app.utils.security import parse_uuid

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit")


def _parse_iso_filter(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _apply_audit_filters(query):
    action = (request.args.get("action") or "").strip().upper()
    status = (request.args.get("status") or "").strip().upper()
    start_dt = _parse_iso_filter(request.args.get("start_date"))
    end_dt = _parse_iso_filter(request.args.get("end_date"))

    if action:
        query = query.filter(AuditLog.action == action)
    if status in {"SUCCESS", "FAILURE"}:
        query = query.filter(AuditLog.status == status)
    if start_dt:
        query = query.filter(AuditLog.timestamp >= start_dt)
    if end_dt:
        query = query.filter(AuditLog.timestamp <= end_dt)
    return query


@audit_bp.route("/my", methods=["GET"])
@login_required
def get_my_audit_logs():
    """Return audit events for documents owned by the user plus their own account events."""
    owned_doc_ids = db.session.query(Document.id).filter(Document.owner_id == current_user.id)
    query = AuditLog.query.filter(
        sa.or_(
            AuditLog.document_id.in_(owned_doc_ids),
            sa.and_(AuditLog.document_id.is_(None), AuditLog.actor_id == current_user.id),
        )
    )
    query = _apply_audit_filters(query)
    entries = query.order_by(AuditLog.id.desc()).limit(200).all()
    return jsonify({"audit_logs": [entry.to_dict() for entry in entries]}), 200


@audit_bp.route("/documents/<doc_id>", methods=["GET"])
@login_required
def get_document_audit_logs(doc_id: str):
    """Return immutable audit events for a specific document (Owner or Admin only)."""
    doc_uuid = parse_uuid(doc_id)
    if doc_uuid is None:
        return jsonify({"error": "Document not found or access denied."}), 404

    doc = Document.query.filter_by(id=doc_uuid).first()
    if doc is None:
        record_audit_event(
            actor_id=current_user.id,
            action="ACCESS_DENIED",
            status="FAILURE",
            details={"reason": "audit_doc_not_found", "target_id": str(doc_uuid)},
            commit=True,
        )
        return jsonify({"error": "Document not found or access denied."}), 404

    if not doc.is_deleted:
        try:
            authorize_document_access(
                user=current_user,
                document_id=doc_id,
                operation=OP_AUDIT_DOC,
            )
        except AuthorizationError as exc:
            return jsonify({"error": exc.message}), exc.status_code
    else:
        # Allow owner or admin to inspect audit history of deleted documents
        if doc.owner_id != current_user.id and current_user.role != "ADMIN":
            record_audit_event(
                actor_id=current_user.id,
                action="ACCESS_DENIED",
                status="FAILURE",
                document_id=doc.id,
                details={"reason": "unauthorized_deleted_doc_audit"},
                commit=True,
            )
            return jsonify({"error": "Document not found or access denied."}), 404

    query = AuditLog.query.filter(AuditLog.document_id == doc.id)
    query = _apply_audit_filters(query)
    entries = query.order_by(AuditLog.id.desc()).limit(200).all()
    return jsonify({"audit_logs": [entry.to_dict() for entry in entries]}), 200


@audit_bp.route("/verify", methods=["GET"])
@login_required
def verify_audit_integrity():
    """Verify full SHA-256 hash chain and external anchors."""
    report = verify_audit_chain()
    # Expose granular error details to ADMINs; return summary + boolean to standard users
    if current_user.role != "ADMIN":
        sanitized = {
            "valid": report["valid"],
            "total_records": report["total_records"],
            "latest_hash": report["latest_hash"],
            "anchor_count": report["anchor_count"],
            "anchor_status": report["anchor_status"],
            "error_count": len(report["errors"]),
        }
        return jsonify(sanitized), 200

    return jsonify(report), 200
