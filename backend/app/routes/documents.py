"""Private document upload, listing, viewing, downloading, and deletion endpoints."""

import io

from flask import Blueprint, current_app, jsonify, request, send_file
from flask_login import current_user, login_required
import sqlalchemy as sa

from app.extensions import db
from app.models import Document, DocumentPermission, utc_now
from app.services.audit_service import record_audit_event
from app.services.authorization import (
    OP_DELETE,
    OP_DOWNLOAD,
    OP_VIEW,
    AuthorizationError,
    authorize_document_access,
)
from app.services.storage_service import StorageError, generate_storage_key, storage_service
from app.utils.security import sanitize_filename, validate_file_content

documents_bp = Blueprint("documents", __name__, url_prefix="/api/documents")


@documents_bp.route("/upload", methods=["POST"])
@login_required
def upload_document():
    """Upload a private document after filename sanitization and magic-byte validation."""
    if "file" not in request.files:
        record_audit_event(
            actor_id=current_user.id,
            action="UPLOAD_REJECTED",
            status="FAILURE",
            details={"reason": "missing_file_part"},
            commit=True,
        )
        return jsonify({"error": "No file part provided."}), 400

    file_storage = request.files["file"]
    fn_ok, safe_name_or_err, ext = sanitize_filename(file_storage.filename or "")
    if not fn_ok:
        record_audit_event(
            actor_id=current_user.id,
            action="UPLOAD_REJECTED",
            status="FAILURE",
            details={"reason": "invalid_filename", "error": safe_name_or_err},
            commit=True,
        )
        return jsonify({"error": safe_name_or_err}), 400

    max_bytes = int(current_app.config.get("MAX_UPLOAD_BYTES", 10 * 1024 * 1024))
    file_bytes = file_storage.read()
    content_ok, mime_or_err, sha256_hex = validate_file_content(file_bytes, ext, max_bytes)
    if not content_ok:
        record_audit_event(
            actor_id=current_user.id,
            action="UPLOAD_REJECTED",
            status="FAILURE",
            details={"reason": "invalid_content", "filename": safe_name_or_err, "error": mime_or_err},
            commit=True,
        )
        return jsonify({"error": mime_or_err}), 400

    storage_key = generate_storage_key(ext)
    try:
        storage_service.put_object(storage_key, file_bytes, mime_or_err)
    except StorageError as exc:
        current_app.logger.error("Storage error during upload: %s", exc)
        return jsonify({"error": f"Failed to store document securely: {exc}"}), 500

    doc = Document(
        owner_id=current_user.id,
        filename=safe_name_or_err,
        storage_key=storage_key,
        file_type=mime_or_err,
        file_extension=ext,
        file_size=len(file_bytes),
        sha256_checksum=sha256_hex,
    )

    try:
        db.session.add(doc)
        db.session.flush()
        record_audit_event(
            actor_id=current_user.id,
            action="DOCUMENT_UPLOADED",
            status="SUCCESS",
            document_id=doc.id,
            details={"filename": doc.filename, "file_type": doc.file_type, "file_size": doc.file_size},
            commit=False,
        )
        db.session.commit()
    except Exception:
        current_app.logger.exception("Failed to persist uploaded document metadata.")
        db.session.rollback()
        try:
            storage_service.delete_object(storage_key)
        except StorageError:
            pass
        return jsonify({"error": "Failed to persist document metadata."}), 500

    return jsonify({"message": "Document uploaded successfully.", "document": doc.to_dict()}), 201


@documents_bp.route("/owned", methods=["GET"])
@login_required
def list_owned_documents():
    """List documents owned by the authenticated user."""
    docs = (
        Document.query.filter(
            Document.owner_id == current_user.id,
            Document.is_deleted.is_(False),
        )
        .order_by(Document.created_at.desc())
        .all()
    )

    # Count active shares per owned document in one query
    doc_ids = [d.id for d in docs]
    share_counts: dict = {}
    if doc_ids:
        rows = (
            db.session.query(DocumentPermission.document_id, sa.func.count(DocumentPermission.id))
            .filter(
                DocumentPermission.document_id.in_(doc_ids),
                DocumentPermission.is_active.is_(True),
            )
            .group_by(DocumentPermission.document_id)
            .all()
        )
        share_counts = {str(doc_id): count for doc_id, count in rows}

    result = []
    for doc in docs:
        item = doc.to_dict()
        item["active_share_count"] = share_counts.get(str(doc.id), 0)
        item["effective_permission"] = "OWNER"
        result.append(item)

    return jsonify({"documents": result}), 200


@documents_bp.route("/shared", methods=["GET"])
@login_required
def list_shared_documents():
    """List documents actively shared with the authenticated user."""
    rows = (
        db.session.query(Document, DocumentPermission)
        .join(DocumentPermission, DocumentPermission.document_id == Document.id)
        .filter(
            DocumentPermission.shared_with_id == current_user.id,
            DocumentPermission.is_active.is_(True),
            DocumentPermission.revoked_at.is_(None),
            Document.is_deleted.is_(False),
        )
        .order_by(DocumentPermission.created_at.desc())
        .all()
    )

    result = []
    for doc, perm in rows:
        item = doc.to_dict()
        item["permission"] = perm.permission
        item["permission_id"] = str(perm.id)
        item["shared_at"] = perm.created_at.isoformat()
        result.append(item)

    return jsonify({"documents": result}), 200


@documents_bp.route("/<doc_id>", methods=["GET"])
@login_required
def get_document_details(doc_id: str):
    """Fetch document metadata after fresh server-side authorization."""
    try:
        decision = authorize_document_access(
            user=current_user,
            document_id=doc_id,
            operation=OP_VIEW,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    payload = decision.document.to_dict()
    payload["effective_permission"] = decision.effective_role
    return jsonify({"document": payload}), 200


def _stream_authorized_document(doc_id: str, operation: str, as_attachment: bool):
    """Execute fresh DB authorization + audit logging + no-store private streaming."""
    try:
        decision = authorize_document_access(
            user=current_user,
            document_id=doc_id,
            operation=operation,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    doc = decision.document
    try:
        file_bytes = storage_service.get_object_bytes(doc.storage_key)
    except StorageError as exc:
        current_app.logger.error("Storage read error for document %s: %s", doc.id, exc)
        return jsonify({"error": f"Document storage unavailable: {exc}"}), 500

    audit_action = "DOCUMENT_DOWNLOADED" if as_attachment else "DOCUMENT_VIEWED"
    record_audit_event(
        actor_id=current_user.id,
        action=audit_action,
        status="SUCCESS",
        document_id=doc.id,
        details={"effective_role": decision.effective_role, "filename": doc.filename},
        commit=False,
    )
    db.session.commit()

    response = send_file(
        io.BytesIO(file_bytes),
        mimetype=doc.file_type,
        as_attachment=as_attachment,
        download_name=doc.filename,
    )
    # Prevent caching so immediate revocation cannot be bypassed by browser/proxy cache
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    if not as_attachment:
        response.headers["Content-Disposition"] = f'inline; filename="{doc.filename}"'
        response.headers["Content-Security-Policy"] = "sandbox"
    return response


@documents_bp.route("/<doc_id>/view", methods=["GET"])
@login_required
def view_document(doc_id: str):
    """View document inline (permitted for OWNER, VIEW, DOWNLOAD)."""
    return _stream_authorized_document(doc_id, operation=OP_VIEW, as_attachment=False)


@documents_bp.route("/<doc_id>/download", methods=["GET"])
@login_required
def download_document(doc_id: str):
    """Download original document (permitted for OWNER and DOWNLOAD only)."""
    return _stream_authorized_document(doc_id, operation=OP_DOWNLOAD, as_attachment=True)


@documents_bp.route("/<doc_id>", methods=["DELETE"])
@login_required
def delete_document(doc_id: str):
    """Delete an owned document, revoke all shares, and remove stored bytes."""
    try:
        decision = authorize_document_access(
            user=current_user,
            document_id=doc_id,
            operation=OP_DELETE,
            exclusive_lock=True,
        )
    except AuthorizationError as exc:
        return jsonify({"error": exc.message}), exc.status_code

    doc = decision.document
    now = utc_now()
    doc.is_deleted = True
    doc.deleted_at = now

    # Revoke any remaining active permissions atomically
    active_perms = DocumentPermission.query.filter_by(document_id=doc.id, is_active=True).all()
    for perm in active_perms:
        perm.is_active = False
        perm.revoked_at = now

    record_audit_event(
        actor_id=current_user.id,
        action="DOCUMENT_DELETED",
        status="SUCCESS",
        document_id=doc.id,
        details={"filename": doc.filename, "revoked_shares": len(active_perms)},
        commit=False,
    )
    db.session.commit()

    # Delete underlying private blob after metadata & audit commit
    try:
        storage_service.delete_object(doc.storage_key)
    except StorageError as exc:
        current_app.logger.error("Failed to remove storage blob %s: %s", doc.storage_key, exc)

    return jsonify({"message": "Document deleted successfully."}), 200
