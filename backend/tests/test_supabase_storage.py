"""Tests for Supabase Storage integration, private bucket isolation, and revocation enforcement."""

import io
from unittest.mock import patch

import pytest
from flask import Flask

from app.services.storage_service import StorageError, StorageService
from tests.conftest import login_user, register_user, sample_pdf_bytes


class _FakeSupabaseBucket:
    """In-memory stand-in for Supabase Storage private bucket API."""

    def __init__(self, store: dict[str, bytes], calls: list[tuple]):
        self._store = store
        self._calls = calls

    def upload(self, path: str, file: bytes, file_options: dict | None = None):
        self._calls.append(("upload", path, file_options))
        if path in self._store and (file_options or {}).get("upsert") != "true":
            raise RuntimeError("Object already exists")
        self._store[path] = bytes(file)
        return {"path": path}

    def download(self, path: str) -> bytes:
        self._calls.append(("download", path))
        if path not in self._store:
            raise RuntimeError("Object not found")
        return self._store[path]

    def remove(self, paths: list[str]):
        self._calls.append(("remove", list(paths)))
        for p in paths:
            self._store.pop(p, None)
        return []

    def get_public_url(self, path: str):  # pragma: no cover - must never be invoked
        raise AssertionError("get_public_url must never be called by CipherNest")


class _FakeSupabaseClient:
    def __init__(self, store: dict[str, bytes], calls: list[tuple]):
        self._store = store
        self._calls = calls
        self.storage = self

    def from_(self, bucket_name: str):
        self._calls.append(("bucket", bucket_name))
        return _FakeSupabaseBucket(self._store, self._calls)


def test_supabase_storage_service_unit_roundtrip():
    """Verify StorageService uses Supabase SDK for upload/download/remove without public URLs."""
    mini_app = Flask(__name__)
    mini_app.config.update(
        STORAGE_BACKEND="supabase",
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="test-service-role-key",
        SUPABASE_BUCKET="trustvault-documents",
    )

    store: dict[str, bytes] = {}
    calls: list[tuple] = []
    svc = StorageService()

    with mini_app.app_context():
        with patch("app.services.storage_service.create_client", return_value=_FakeSupabaseClient(store, calls)) as mk:
            svc.put_object("documents/abc.pdf", b"%PDF-1.4\n%%EOF\n", "application/pdf")
            mk.assert_called_once_with("https://example.supabase.co", "test-service-role-key")
            assert ("bucket", "trustvault-documents") in calls
            assert ("upload", "documents/abc.pdf", {"content-type": "application/pdf", "upsert": "false"}) in calls

            downloaded = svc.get_object_bytes("documents/abc.pdf")
            assert downloaded == b"%PDF-1.4\n%%EOF\n"

            svc.delete_object("documents/abc.pdf")
            assert "documents/abc.pdf" not in store


def test_supabase_storage_rejects_missing_or_masked_credentials():
    """Verify masked or missing service role keys raise StorageError without crashing."""
    mini_app = Flask(__name__)
    mini_app.config.update(
        STORAGE_BACKEND="supabase",
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="sb_secret_••••",
        SUPABASE_BUCKET="trustvault-documents",
    )

    svc = StorageService()
    with mini_app.app_context():
        with pytest.raises(StorageError):
            svc.put_object("documents/abc.pdf", b"hello", "text/plain")


def test_supabase_http_upload_view_download_and_immediate_revocation(app, make_client, monkeypatch):
    """End-to-end PostgreSQL + Supabase Storage test covering upload, view, download, and revocation."""
    app.config["STORAGE_BACKEND"] = "supabase"
    app.config["SUPABASE_URL"] = "https://example.supabase.co"
    app.config["SUPABASE_SERVICE_ROLE_KEY"] = "test-service-role-key"
    app.config["SUPABASE_BUCKET"] = "trustvault-documents"

    store: dict[str, bytes] = {}
    calls: list[tuple] = []

    monkeypatch.setattr(
        "app.services.storage_service.create_client",
        lambda url, key: _FakeSupabaseClient(store, calls),
    )

    alice = make_client()
    bob = make_client()
    register_user(alice, "Alice", "alice@example.com")
    register_user(bob, "Bob", "bob@example.com")
    _, alice_csrf = login_user(alice, "alice@example.com")
    login_user(bob, "bob@example.com")

    # 1. Owner uploads PDF -> stored in trustvault-documents private bucket
    pdf_data = sample_pdf_bytes("Supabase Secret")
    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(pdf_data), "supabase_secret.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    assert up_res.status_code == 201
    doc_payload = up_res.get_json()["document"]
    doc_id = doc_payload["id"]
    assert "storage_key" not in doc_payload
    assert "supabase.co" not in str(doc_payload)
    assert len(store) == 1

    # 2. Unshared Bob cannot view or download (storage download must NOT be called)
    calls_before_unauth = len(calls)
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 404
    assert len(calls) == calls_before_unauth

    # 3. Share VIEW -> Bob can view, cannot download
    share_view = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "VIEW"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_view.status_code == 201
    perm_id = share_view.get_json()["permission"]["id"]

    view_res = bob.get(f"/api/documents/{doc_id}/view")
    assert view_res.status_code == 200
    assert view_res.data == pdf_data
    assert "no-store" in view_res.headers.get("Cache-Control", "")

    calls_before_blocked_dl = len(calls)
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert len(calls) == calls_before_blocked_dl

    # 4. Revoke VIEW, re-share DOWNLOAD -> both view and download succeed
    assert alice.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    share_dl = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_dl.status_code == 201
    dl_perm_id = share_dl.get_json()["permission"]["id"]

    dl_res = bob.get(f"/api/documents/{doc_id}/download")
    assert dl_res.status_code == 200
    assert dl_res.data == pdf_data

    # 5. Immediate revocation -> Bob immediately blocked before storage download is ever touched
    assert alice.delete(f"/api/documents/{doc_id}/share/{dl_perm_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    calls_after_revoke = len(calls)
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert len(calls) == calls_after_revoke

    # 6. Owner deletes document -> object removed from Supabase Storage
    assert alice.delete(f"/api/documents/{doc_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    assert len(store) == 0
