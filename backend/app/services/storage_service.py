"""Private object storage abstraction for TrustVault.

Supports:
- "supabase": Private Supabase Storage bucket via the official Supabase Python SDK
- "s3": Private S3 / Cloudflare R2 / MinIO bucket via boto3
- "local_private": Isolated local filesystem directory outside the web root

Public storage URLs are never generated or exposed. All downloads and inline
views are authorized against PostgreSQL and streamed through the Flask backend.
"""

import os
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from flask import current_app
from supabase import Client, create_client
from storage3.utils import StorageException


class StorageError(Exception):
    """Raised when reading or writing private object storage fails."""


def generate_storage_key(extension: str) -> str:
    """Generate an opaque, unguessable storage key decoupled from user filenames."""
    clean_ext = extension.lower() if extension.startswith(".") else f".{extension.lower()}"
    return f"documents/{uuid.uuid4().hex}{clean_ext}"


class StorageService:
    """Unified private storage interface supporting Supabase, S3-compatible buckets, and local storage."""

    def __init__(self) -> None:
        self._s3_clients: dict[tuple[str, str, str, str], object] = {}
        self._supabase_clients: dict[tuple[str, str], Client] = {}

    def _backend(self) -> str:
        return current_app.config.get("STORAGE_BACKEND", "local_private").strip().lower()

    def _get_s3_client(self):
        endpoint_url = current_app.config.get("S3_ENDPOINT_URL") or ""
        region = current_app.config.get("S3_REGION") or "auto"
        access_key = current_app.config.get("S3_ACCESS_KEY_ID") or ""
        secret_key = current_app.config.get("S3_SECRET_ACCESS_KEY") or ""
        cache_key = (endpoint_url, region, access_key, secret_key)

        if cache_key not in self._s3_clients:
            self._s3_clients[cache_key] = boto3.client(
                "s3",
                endpoint_url=endpoint_url or None,
                region_name=region,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
            )
        return self._s3_clients[cache_key]

    def _get_supabase_bucket(self):
        url = (current_app.config.get("SUPABASE_URL") or "").strip()
        service_key = (current_app.config.get("SUPABASE_SERVICE_ROLE_KEY") or "").strip()
        bucket = (current_app.config.get("SUPABASE_BUCKET") or "trustvault-documents").strip()

        if not url or not service_key or "\u2022" in service_key or "replace-with" in service_key:
            raise StorageError("Supabase Storage credentials are missing or unconfigured.")
        if not bucket:
            raise StorageError("SUPABASE_BUCKET is not configured.")

        cache_key = (url, service_key)
        if cache_key not in self._supabase_clients:
            self._supabase_clients[cache_key] = create_client(url, service_key)

        return self._supabase_clients[cache_key].storage.from_(bucket)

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
        """Store file bytes privately without creating public URLs."""
        backend = self._backend()
        if backend == "supabase":
            try:
                self._get_supabase_bucket().upload(
                    path=storage_key,
                    file=data,
                    file_options={"content-type": content_type, "upsert": "false"},
                )
            except StorageError:
                raise
            except (StorageException, Exception) as exc:
                current_app.logger.error("Supabase Storage upload failed: %s", exc)
                detail = str(exc).strip()[:200]
                raise StorageError(
                    f"Failed to upload document to private Supabase Storage ({detail})."
                ) from exc
            return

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
                raise StorageError("Failed to upload object to private S3 storage.") from exc
            return

        target = self._safe_local_path(storage_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "wb") as fh:
            fh.write(data)

    def get_object_bytes(self, storage_key: str) -> bytes:
        """Retrieve file bytes for backend-authorized streaming only."""
        backend = self._backend()
        if backend == "supabase":
            try:
                data = self._get_supabase_bucket().download(storage_key)
                if not isinstance(data, (bytes, bytearray)):
                    raise StorageError("Unexpected response type from Supabase Storage.")
                return bytes(data)
            except StorageError:
                raise
            except (StorageException, Exception) as exc:
                current_app.logger.error("Supabase Storage download failed: %s", exc)
                detail = str(exc).strip()[:200]
                raise StorageError(
                    f"Failed to retrieve document from private Supabase Storage ({detail})."
                ) from exc

        if backend == "s3":
            bucket = current_app.config.get("S3_BUCKET_NAME")
            if not bucket:
                raise StorageError("S3_BUCKET_NAME is not configured.")
            try:
                response = self._get_s3_client().get_object(Bucket=bucket, Key=storage_key)
                return response["Body"].read()
            except (BotoCoreError, ClientError) as exc:
                raise StorageError("Failed to retrieve object from private S3 storage.") from exc

        target = self._safe_local_path(storage_key)
        if not target.is_file():
            raise StorageError("Stored document blob not found.")
        with open(target, "rb") as fh:
            return fh.read()

    def delete_object(self, storage_key: str) -> None:
        """Delete file bytes from private object storage."""
        backend = self._backend()
        if backend == "supabase":
            try:
                self._get_supabase_bucket().remove([storage_key])
            except StorageError:
                raise
            except (StorageException, Exception) as exc:
                current_app.logger.error("Supabase Storage delete failed: %s", exc)
                detail = str(exc).strip()[:200]
                raise StorageError(
                    f"Failed to delete document from private Supabase Storage ({detail})."
                ) from exc
            return

        if backend == "s3":
            bucket = current_app.config.get("S3_BUCKET_NAME")
            if not bucket:
                raise StorageError("S3_BUCKET_NAME is not configured.")
            try:
                self._get_s3_client().delete_object(Bucket=bucket, Key=storage_key)
            except (BotoCoreError, ClientError) as exc:
                raise StorageError("Failed to delete object from private S3 storage.") from exc
            return

        target = self._safe_local_path(storage_key)
        if target.is_file():
            os.remove(target)


storage_service = StorageService()
