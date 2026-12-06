"""Administrative overview endpoints enforcing explicit ADMIN RBAC policy."""

from functools import wraps

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
import sqlalchemy as sa

from app.extensions import db
from app.models import AuditLog, Document, DocumentPermission, User
from app.routes.audit import _apply_audit_filters
from app.services.audit_service import record_audit_event, verify_audit_chain

admin_bp = Blueprint("admin", __name__, url_prefix="/api/admin")


def admin_required(fn):
    """Ensure the authenticated user holds the ADMIN role."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({"error": "Authentication required."}), 401
        if current_user.role != "ADMIN":
            record_audit_event(
                actor_id=current_user.id,
                action="ACCESS_DENIED",
                status="FAILURE",
                details={"reason": "admin_role_required", "path": request.path},
                commit=True,
            )
            return jsonify({"error": "Administrator privileges required."}), 403
        return fn(*args, **kwargs)

    return wrapper


@admin_bp.route("/users", methods=["GET"])
@login_required
@admin_required
def list_users():
    """Return user directory overview without sensitive fields."""
    users = User.query.order_by(User.created_at.desc()).all()
    doc_counts = dict(
        db.session.query(Document.owner_id, sa.func.count(Document.id))
        .filter(Document.is_deleted.is_(False))
        .group_by(Document.owner_id)
        .all()
    )

    payload = []
    for u in users:
        item = u.to_public_dict()
        item["is_active"] = u.is_active
        item["owned_document_count"] = doc_counts.get(u.id, 0)
        payload.append(item)
    return jsonify({"users": payload}), 200


@admin_bp.route("/documents", methods=["GET"])
@login_required
@admin_required
def list_all_documents():
    """Return document metadata overview (never exposes file content or storage_key)."""
    docs = Document.query.order_by(Document.created_at.desc()).all()
    share_counts = dict(
        db.session.query(DocumentPermission.document_id, sa.func.count(DocumentPermission.id))
        .filter(DocumentPermission.is_active.is_(True))
        .group_by(DocumentPermission.document_id)
        .all()
    )
    payload = []
    for d in docs:
        item = d.to_dict()
        item["is_deleted"] = d.is_deleted
        item["active_share_count"] = share_counts.get(d.id, 0)
        payload.append(item)
    return jsonify({"documents": payload}), 200


@admin_bp.route("/audit", methods=["GET"])
@login_required
@admin_required
def list_system_audit():
    """Return system-wide audit events and full chain verification status."""
    query = _apply_audit_filters(AuditLog.query)
    entries = query.order_by(AuditLog.id.desc()).limit(300).all()
    verification = verify_audit_chain()
    return (
        jsonify(
            {
                "audit_logs": [e.to_dict() for e in entries],
                "verification": verification,
            }
        ),
        200,
    )
