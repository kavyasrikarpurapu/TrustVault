"""Document sharing and immediate permission revocation endpoints."""

from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import DocumentPermission, User
from app.services.audit_service import record_audit_event
from app.services.authorization import (
    OP_SHARE,
    VALID_SHARE_PERMISSIONS,
    AuthorizationError,
    authorize_document_access,
    revoke_permission_atomically,
)
from app.utils.security import normalize_email, parse_uuid

sharing_bp = Blueprint("sharing", __name__, url_prefix="/api/documents")


@sharing_bp.route("/<doc_id>/share", methods=["POST"])
@login_required
def share_document(doc_id: str):
    """Grant VIEW or DOWNLOAD access for an owned document to a specific recipient."""
    try:
        decision = authorize_document_access(
            user=current_user,
            document_id=doc_id,
            operation=OP_SHARE,
            exclusive_lock=True,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    data = request.get_json(silent=True) or {}
    permission_level = str(data.get("permission", "")).strip().upper()
    if permission_level not in VALID_SHARE_PERMISSIONS:
        return jsonify({"error": "Permission must be 'VIEW' or 'DOWNLOAD'."}), 400

    recipient = None
    if data.get("recipient_id"):
        recipient_uuid = parse_uuid(data.get("recipient_id"))
        if recipient_uuid is not None:
            recipient = User.query.filter_by(id=recipient_uuid, is_active=True).first()
    elif data.get("recipient_email") or data.get("email"):
        email = normalize_email(data.get("recipient_email") or data.get("email"))
        recipient = User.query.filter_by(email=email, is_active=True).first()

    if recipient is None:
        return jsonify({"error": "Recipient user not found."}), 404

    if recipient.id == decision.document.owner_id:
        return jsonify({"error": "Document owner cannot share a document with themselves."}), 400

    existing_active = DocumentPermission.query.filter_by(
        document_id=decision.document.id,
        shared_with_id=recipient.id,
        is_active=True,
    ).first()
    if existing_active is not None:
        return (
            jsonify(
                {
                    "error": (
                        f"Active '{existing_active.permission}' permission already exists for {recipient.email}. "
                        "Revoke the existing permission before granting a new one."
                    )
                }
            ),
            409,
        )

    perm = DocumentPermission(
        document_id=decision.document.id,
        owner_id=decision.document.owner_id,
        shared_with_id=recipient.id,
        permission=permission_level,
        is_active=True,
        revoked_at=None,
    )

    try:
        db.session.add(perm)
        db.session.flush()
        record_audit_event(
            actor_id=current_user.id,
            action="DOCUMENT_SHARED",
            status="SUCCESS",
            document_id=decision.document.id,
            details={
                "permission_id": str(perm.id),
                "shared_with_id": str(recipient.id),
                "shared_with_email": recipient.email,
                "permission": permission_level,
            },
            commit=False,
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "Active permission already exists for this recipient."}), 409

    return (
        jsonify(
            {
                "message": f"Granted {permission_level} access to {recipient.email}.",
                "permission": perm.to_dict(),
            }
        ),
        201,
    )


@sharing_bp.route("/<doc_id>/permissions", methods=["GET"])
@login_required
def list_document_permissions(doc_id: str):
    """List sharing permissions for an owned document."""
    try:
        decision = authorize_document_access(
            user=current_user,
            document_id=doc_id,
            operation=OP_SHARE,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    perms = (
        DocumentPermission.query.filter_by(document_id=decision.document.id)
        .order_by(DocumentPermission.is_active.desc(), DocumentPermission.created_at.desc())
        .all()
    )
    return jsonify({"permissions": [p.to_dict() for p in perms]}), 200


@sharing_bp.route("/<doc_id>/share/<permission_id>", methods=["DELETE"])
@login_required
def revoke_document_permission(doc_id: str, permission_id: str):
    """Immediately revoke an active document sharing permission."""
    try:
        perm = revoke_permission_atomically(
            actor=current_user,
            document_id=doc_id,
            permission_id=permission_id,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    return (
        jsonify(
            {
                "message": "Permission revoked immediately.",
                "permission": perm.to_dict(),
            }
        ),
        200,
    )
