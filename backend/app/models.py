"""SQLAlchemy ORM models for CipherNest."""

import uuid
from datetime import datetime, timezone

import sqlalchemy as sa
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    """Registered CipherNest user with role-based access control."""

    __tablename__ = "users"

    id = db.Column(db.Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = db.Column(db.String(50), nullable=False, index=True)
    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="USER")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)

    __table_args__ = (
        db.CheckConstraint("role IN ('USER', 'ADMIN')", name="ck_users_valid_role"),
    )

    owned_documents = db.relationship(
        "Document",
        back_populates="owner",
        foreign_keys="Document.owner_id",
        lazy="dynamic",
    )
    sessions = db.relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash password using Werkzeug's strong salted scrypt/pbkdf2 hashing."""
        self.password_hash = generate_password_hash(raw_password, method="scrypt")

    def verify_password(self, raw_password: str) -> bool:
        """Verify candidate password in constant time."""
        return check_password_hash(self.password_hash, raw_password)

    def get_id(self) -> str:
        """Return string UUID required by Flask-Login."""
        return str(self.id)

    def to_public_dict(self) -> dict:
        """Serialize non-sensitive user identity fields only."""
        return {
            "id": str(self.id),
            "username": self.username,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at.isoformat(),
        }


class UserSession(db.Model):
    """Server-side session record enabling immediate logout and expiry enforcement."""

    __tablename__ = "user_sessions"

    id = db.Column(db.Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    token_hash = db.Column(db.String(64), nullable=False, unique=True, index=True)
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    user = db.relationship("User", back_populates="sessions")

    def is_valid(self, now: datetime | None = None) -> bool:
        """Check whether the server-side session is unrevoked and unexpired."""
        check_time = now or utc_now()
        if self.revoked_at is not None:
            return False
        expires = self.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        return expires > check_time


class Document(db.Model):
    """Metadata for a private document stored in private object storage."""

    __tablename__ = "documents"

    id = db.Column(db.Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    owner_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    filename = db.Column(db.String(255), nullable=False)
    storage_key = db.Column(db.String(512), nullable=False, unique=True)
    file_type = db.Column(db.String(128), nullable=False)
    file_extension = db.Column(db.String(20), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    sha256_checksum = db.Column(db.String(64), nullable=False)
    is_deleted = db.Column(db.Boolean, nullable=False, default=False, index=True)
    deleted_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    __table_args__ = (
        db.CheckConstraint("file_size > 0", name="ck_documents_positive_size"),
    )

    owner = db.relationship(
        "User",
        back_populates="owned_documents",
        foreign_keys=[owner_id],
    )
    permissions = db.relationship(
        "DocumentPermission",
        back_populates="document",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    def to_dict(self, include_owner: bool = True) -> dict:
        """Serialize document metadata without ever exposing storage_key."""
        payload = {
            "id": str(self.id),
            "owner_id": str(self.owner_id),
            "filename": self.filename,
            "file_type": self.file_type,
            "file_extension": self.file_extension,
            "file_size": self.file_size,
            "sha256_checksum": self.sha256_checksum,
            "created_at": self.created_at.isoformat(),
        }
        if include_owner and self.owner is not None:
            payload["owner"] = {
                "id": str(self.owner.id),
                "username": self.owner.username,
                "email": self.owner.email,
            }
        return payload


class DocumentPermission(db.Model):
    """Explicit per-recipient access control grant for a private document."""

    __tablename__ = "document_permissions"

    id = db.Column(db.Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    document_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    owner_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    shared_with_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    permission = db.Column(db.String(20), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    revoked_at = db.Column(db.DateTime(timezone=True), nullable=True)

    __table_args__ = (
        db.CheckConstraint("permission IN ('VIEW', 'DOWNLOAD')", name="ck_doc_perm_valid_level"),
        db.CheckConstraint("owner_id <> shared_with_id", name="ck_doc_perm_no_self_share"),
        db.CheckConstraint(
            "(is_active = true AND revoked_at IS NULL) OR (is_active = false AND revoked_at IS NOT NULL)",
            name="ck_doc_perm_active_revoked_state",
        ),
        db.Index(
            "uq_active_doc_recipient",
            "document_id",
            "shared_with_id",
            unique=True,
            postgresql_where=sa.text("is_active = true"),
        ),
    )

    document = db.relationship("Document", back_populates="permissions")
    owner = db.relationship("User", foreign_keys=[owner_id])
    shared_with = db.relationship("User", foreign_keys=[shared_with_id])

    def to_dict(self) -> dict:
        """Serialize sharing grant metadata."""
        return {
            "id": str(self.id),
            "document_id": str(self.document_id),
            "owner_id": str(self.owner_id),
            "shared_with_id": str(self.shared_with_id),
            "shared_with": self.shared_with.to_public_dict() if self.shared_with else None,
            "permission": self.permission,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
        }


class AuditLog(db.Model):
    """Append-only SHA-256 hash-chained audit record."""

    __tablename__ = "audit_logs"

    id = db.Column(
        db.BigInteger().with_variant(db.Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    actor_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    action = db.Column(db.String(64), nullable=False, index=True)
    status = db.Column(db.String(20), nullable=False, default="SUCCESS")
    document_id = db.Column(
        db.Uuid(as_uuid=True),
        db.ForeignKey("documents.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    previous_hash = db.Column(db.String(64), nullable=False)
    current_hash = db.Column(db.String(64), nullable=False, unique=True)

    __table_args__ = (
        db.CheckConstraint("status IN ('SUCCESS', 'FAILURE')", name="ck_audit_valid_status"),
    )

    actor = db.relationship("User", foreign_keys=[actor_id])
    document = db.relationship("Document", foreign_keys=[document_id])

    def to_dict(self) -> dict:
        """Serialize immutable audit entry."""
        return {
            "id": self.id,
            "actor_id": str(self.actor_id) if self.actor_id else None,
            "actor_email": self.actor.email if self.actor else None,
            "actor_username": self.actor.username if self.actor else None,
            "action": self.action,
            "status": self.status,
            "document_id": str(self.document_id) if self.document_id else None,
            "document_filename": self.document.filename if self.document else None,
            "details": self.details,
            "timestamp": self.timestamp.isoformat(),
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash,
        }


class AuthAttempt(db.Model):
    """Database-backed brute-force rate-limiting tracker for authentication endpoints."""

    __tablename__ = "auth_attempts"

    id = db.Column(
        db.BigInteger().with_variant(db.Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    scope_key = db.Column(db.String(255), nullable=False, index=True)
    attempted_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
