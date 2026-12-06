"""Private object storage abstraction for TrustVault.

Documents are stored strictly in private object storage (S3/R2 compatible bucket
with no public ACLs, or an isolated private directory outside the web root for
local development/testing). Public storage URLs are never generated or exposed.
"""

import os
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from flask import current_app


class StorageError(Exception):
    """Raised when reading or writing private object storage fails."""


def generate_storage_key(extension: str) -> str:
    """Generate an opaque, unguessable storage key decoupled from user filenames."""
    clean_ext = extension.lower() if extension.startswith(".") else f".{extension.lower()}"
    return f"documents/{uuid.uuid4().hex}{clean_ext}"


class StorageService:
    """Unified private storage interface supporting S3-compatible buckets and private local storage."""

    def __init__(self) -> None:
        self._s3_client = None

    def _backend(self) -> str:
        return current_app.config.get("STORAGE_BACKEND", "local_private").lower()

    def _get_s3_client(self):
        if self._s3_client is None:
            endpoint_url = current_app.config.get("S3_ENDPOINT_URL") or None
            region = current_app.config.get("S3_REGION") or "auto"
            self._s3_client = boto3.client(
                "s3",
                endpoint_url=endpoint_url,
                region_name=region,
                aws_access_key_id=current_app.config.get("S3_ACCESS_KEY_ID"),
                aws_secret_access_key=current_app.config.get("S3_SECRET_ACCESS_KEY"),
            )
        return self._s3_client

    def _local_root(self) -> Path:
        root = Path(current_app.config["LOCAL_STORAGE_PATH"]).resolve()
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _safe_local_path(self, storage_key: str) -> Path:
        root = self._local_root()
        candidate = (root / storage_key).resolve()
        # Prevent path traversal outside the private storage root
        if root not in candidate.parents:
            raise StorageError("Invalid storage key path traversal attempt.")
        return candidate

    def put_object(self, storage_key: str, data: bytes, content_type: str) -> None:
        """Store file bytes privately."""
        backend = self._backend()
        if backend == "s3":
            bucket = current_app.config.get("S3_BUCKET_NAME")
            if not bucket:
                raise StorageError("S3_BUCKET_NAME is not configured.")
            try:
                self._get_s3_client().put_object(
                    Bucket=bucket,
                    Key=storage_key,
                    Body=data,
                    ContentType=content_type,
                    ACL="private",
                )
            except (BotoCoreError, ClientError) as exc:
                raise StorageError(f"Failed to upload object to private S3 storage: {exc}") from exc
            return

        target = self._safe_local_path(storage_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(data)

    def get_object_bytes(self, storage_key: str) -> bytes:
        """Retrieve file bytes for backend-authorized streaming only."""
        backend = self._backend()
        if backend == "s3":
            bucket = current_app.config.get("S3_BUCKET_NAME")
            if not bucket:
                raise StorageError("S3_BUCKET_NAME is not configured.")
            try:
                response = self._get_s3_client().get_object(Bucket=bucket, Key=storage_key)
                return response["Body"].read()
            except (BotoCoreError, ClientError) as exc:
                raise StorageError(f"Failed to retrieve object from private S3 storage: {exc}") from exc

        target = self._safe_local_path(storage_key)
        if not target.is_file():
            raise StorageError("Stored document blob not found.")
        with open(target, "rb") as fh:
            return fh.read()

    def delete_object(self, storage_key: str) -> None:
        """Delete file bytes from private object storage."""
        backend = self._backend()
        if backend == "s3":
            bucket = current_app.config.get("S3_BUCKET_NAME")
            if not bucket:
                raise StorageError("S3_BUCKET_NAME is not configured.")
            try:
                self._get_s3_client().delete_object(Bucket=bucket, Key=storage_key)
            except (BotoCoreError, ClientError) as exc:
                raise StorageError(f"Failed to delete object from private S3 storage: {exc}") from exc
            return

        target = self._safe_local_path(storage_key)
        if target.is_file():
            os.remove(target)


storage_service = StorageService()
