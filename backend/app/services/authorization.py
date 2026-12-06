"""Central server-side authorization engine and immediate revocation enforcement.

Every document operation MUST pass through this module. Never trust client-supplied
role flags, UI visibility, cached permissions, or URL parameters.
"""

from dataclasses import dataclass

import sqlalchemy as sa

from app.extensions import db
from app.models import Document, DocumentPermission, User, utc_now
from app.services.audit_service import record_audit_event
from app.utils.security import parse_uuid

OP_VIEW = "VIEW"
OP_DOWNLOAD = "DOWNLOAD"
OP_SHARE = "SHARE"
OP_REVOKE = "REVOKE"
OP_DELETE = "DELETE"
OP_AUDIT_DOC = "AUDIT_DOC"

VALID_SHARE_PERMISSIONS = {"VIEW", "DOWNLOAD"}


class AuthorizationError(Exception):
    """Structured authorization failure carrying HTTP status and safe client message."""

    def __init__(self, message: str, status_code: int = 403, audit_action: str = "ACCESS_DENIED") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.audit_action = audit_action


@dataclass
class AuthzDecision:
    """Result of a fresh PostgreSQL authorization check."""

    document: Document
    effective_role: str  # OWNER, VIEW, DOWNLOAD, ADMIN
    permission_record: DocumentPermission | None = None


def require_authenticated_user(user: User | None) -> User:
    """Step 1: Verify the caller has an active authenticated session."""
    if user is None or not getattr(user, "is_authenticated", False) or not getattr(user, "is_active", False):
        raise AuthorizationError("Authentication required.", status_code=401, audit_action="SESSION_INVALID")
    return user


def _lock_document(document_uuid, exclusive: bool = False) -> Document | None:
    """Fetch non-deleted document with PostgreSQL row-level locking."""
    query = (
        db.session.query(Document)
        .populate_existing()
        .filter(
            Document.id == document_uuid,
            Document.is_deleted.is_(False),
        )
    )
    bind = db.session.get_bind()
    dialect_name = bind.dialect.name if bind else ""
    if dialect_name == "postgresql":
        # FOR UPDATE serializes mutations (share/revoke/delete); FOR SHARE blocks behind
        # in-flight revocations so stale permissions cannot be read concurrently.
        query = query.with_for_update(read=not exclusive)
    return query.first()


def authorize_document_access(
    *,
    user: User | None,
    document_id: str,
    operation: str,
    exclusive_lock: bool = False,
    record_failure_audit: bool = True,
) -> AuthzDecision:
    """Perform the full 7-step server-side authorization check against PostgreSQL.

    Checks:
    1. Is the user authenticated and active?
    2. Does the document exist (and is it not deleted)?
    3. Is the user its owner?
    4. If not the owner, does an active permission record exist?
    5. Does the permission allow the requested operation?
    6. Has the permission been revoked?
    7. Is the requested operation permitted for this role?
    """
    actor = require_authenticated_user(user)

    doc_uuid = parse_uuid(document_id)
    if doc_uuid is None:
        if record_failure_audit:
            record_audit_event(
                actor_id=actor.id,
                action="ACCESS_DENIED",
                status="FAILURE",
                document_id=None,
                details={"reason": "invalid_document_id", "operation": operation, "raw_id": str(document_id)[:64]},
                commit=True,
            )
        raise AuthorizationError("Document not found or access denied.", status_code=404)

    # Fetch fresh non-deleted document with PostgreSQL row lock
    document = _lock_document(doc_uuid, exclusive=exclusive_lock)

    if document is None:
        if record_failure_audit:
            record_audit_event(
                actor_id=actor.id,
                action="ACCESS_DENIED",
                status="FAILURE",
                document_id=None,
                details={"reason": "document_not_found", "operation": operation, "target_id": str(doc_uuid)},
                commit=True,
            )
        # Do not leak whether a document existed vs was inaccessible
        raise AuthorizationError("Document not found or access denied.", status_code=404)

    # Step 3: Owner check
    if document.owner_id == actor.id:
        return AuthzDecision(document=document, effective_role="OWNER")

    # Step 7 (Admin Policy): Admins have explicit governance rights to revoke shares and
    # inspect document audit logs, but cannot silently view/download/delete private user content
    # or grant shares on another owner's behalf without explicit sharing.
    if actor.role == "ADMIN" and operation in {OP_REVOKE, OP_AUDIT_DOC}:
        return AuthzDecision(document=document, effective_role="ADMIN")

    # Steps 4, 5, 6: Check active vs revoked permission records freshly in PostgreSQL
    perm_query = (
        db.session.query(DocumentPermission)
        .populate_existing()
        .filter(
            DocumentPermission.document_id == document.id,
            DocumentPermission.shared_with_id == actor.id,
        )
    )
    bind = db.session.get_bind()
    dialect_name = bind.dialect.name if bind else ""
    if dialect_name == "postgresql":
        perm_query = perm_query.with_for_update(read=not exclusive_lock)

    active_perm = perm_query.filter(
        DocumentPermission.is_active.is_(True),
        DocumentPermission.revoked_at.is_(None),
    ).first()

    if active_perm is None:
        # Check if a revoked grant existed so we can give an accurate audit reason
        had_revoked = (
            db.session.query(DocumentPermission.id)
            .filter(
                DocumentPermission.document_id == document.id,
                DocumentPermission.shared_with_id == actor.id,
                DocumentPermission.is_active.is_(False),
            )
            .first()
            is not None
        )
        if had_revoked:
            if record_failure_audit:
                record_audit_event(
                    actor_id=actor.id,
                    action="ACCESS_DENIED",
                    status="FAILURE",
                    document_id=document.id,
                    details={"reason": "permission_revoked", "operation": operation},
                    commit=True,
                )
            raise AuthorizationError(
                "Access denied: your permission to this document has been revoked.",
                status_code=403,
            )

        if record_failure_audit:
            record_audit_event(
                actor_id=actor.id,
                action="ACCESS_DENIED",
                status="FAILURE",
                document_id=document.id,
                details={"reason": "no_permission", "operation": operation},
                commit=True,
            )
        # Return 404 when caller has never been granted access to avoid existence disclosure
        raise AuthorizationError("Document not found or access denied.", status_code=404)

    # Step 5 & 7: Check whether the active grant allows the requested operation
    allowed_by_perm = False
    if operation == OP_VIEW and active_perm.permission in {"VIEW", "DOWNLOAD"}:
        allowed_by_perm = True
    elif operation == OP_DOWNLOAD and active_perm.permission == "DOWNLOAD":
        allowed_by_perm = True

    if not allowed_by_perm:
        if record_failure_audit:
            record_audit_event(
                actor_id=actor.id,
                action="PERMISSION_DENIED",
                status="FAILURE",
                document_id=document.id,
                details={
                    "reason": "insufficient_permission",
                    "operation": operation,
                    "granted_permission": active_perm.permission,
                },
                commit=True,
            )
        raise AuthorizationError(
            f"Operation '{operation}' is not permitted for permission level '{active_perm.permission}'.",
            status_code=403,
            audit_action="PERMISSION_DENIED",
        )

    return AuthzDecision(
        document=document,
        effective_role=active_perm.permission,
        permission_record=active_perm,
    )


def revoke_permission_atomically(
    *,
    actor: User,
    document_id: str,
    permission_id: str,
) -> DocumentPermission:
    """Immediately revoke a sharing grant inside a locked PostgreSQL transaction."""
    decision = authorize_document_access(
        user=actor,
        document_id=document_id,
        operation=OP_REVOKE,
        exclusive_lock=True,
    )
    perm_uuid = parse_uuid(permission_id)
    if perm_uuid is None:
        raise AuthorizationError("Permission record not found.", status_code=404)

    perm_query = db.session.query(DocumentPermission).filter(
        DocumentPermission.id == perm_uuid,
        DocumentPermission.document_id == decision.document.id,
    )
    bind = db.session.get_bind()
    dialect_name = bind.dialect.name if bind else ""
    if dialect_name == "postgresql":
        perm_query = perm_query.with_for_update()

    perm = perm_query.first()
    if perm is None:
        raise AuthorizationError("Permission record not found.", status_code=404)

    if not perm.is_active:
        raise AuthorizationError("Permission has already been revoked.", status_code=409)

    perm.is_active = False
    perm.revoked_at = utc_now()
    db.session.flush()

    record_audit_event(
        actor_id=actor.id,
        action="DOCUMENT_REVOKED",
        status="SUCCESS",
        document_id=decision.document.id,
        details={
            "permission_id": str(perm.id),
            "revoked_user_id": str(perm.shared_with_id),
            "previous_permission": perm.permission,
        },
        commit=False,
    )
    db.session.commit()
    return perm
