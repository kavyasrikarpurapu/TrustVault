"""Document upload, content validation, filename sanitization, and storage isolation tests."""

import io

from tests.conftest import login_user, register_user, sample_pdf_bytes


def test_upload_valid_pdf_and_storage_isolation(make_client):
    client = make_client()
    register_user(client, "Alice", "alice@example.com")
    _, csrf = login_user(client, "alice@example.com")

    res = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "../../secret_report.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": csrf},
    )
    assert res.status_code == 201
    doc = res.get_json()["document"]
    assert doc["filename"] == "secret_report.pdf"
    assert doc["file_type"] == "application/pdf"
    assert "storage_key" not in doc

    # Owner can view and download with no-store cache headers
    view_res = client.get(f"/api/documents/{doc['id']}/view")
    assert view_res.status_code == 200
    assert "no-store" in view_res.headers.get("Cache-Control", "")

    dl_res = client.get(f"/api/documents/{doc['id']}/download")
    assert dl_res.status_code == 200
    assert "attachment" in dl_res.headers.get("Content-Disposition", "")

    # Owner can delete; subsequent fetches fail
    del_res = client.delete(f"/api/documents/{doc['id']}", headers={"X-CSRFToken": csrf})
    assert del_res.status_code == 200
    assert client.get(f"/api/documents/{doc['id']}").status_code == 404


def test_reject_invalid_extension_spoofed_mime_and_oversized_files(make_client):
    client = make_client()
    register_user(client, "Bob", "bob@example.com")
    _, csrf = login_user(client, "bob@example.com")

    # 1. Disallowed executable/HTML extensions
    for bad_name in ("malware.exe", "xss.html", "payload.svg"):
        res = client.post(
            "/api/documents/upload",
            data={"file": (io.BytesIO(b"<script>alert(1)</script>"), bad_name)},
            content_type="multipart/form-data",
            headers={"X-CSRFToken": csrf},
        )
        assert res.status_code == 400

    # 2. Spoofed PDF containing plain HTML instead of PDF signature
    spoof_res = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"<html>not a pdf</html>"), "fake.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": csrf},
    )
    assert spoof_res.status_code == 400

    # 3. Spoofed PNG header
    fake_png = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(b"not-a-real-png-binary"), "fake.png")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": csrf},
    )
    assert fake_png.status_code == 400

    # 4. Oversized file (> 1 MB test limit)
    huge_txt = b"A" * (1024 * 1024 + 128)
    big_res = client.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(huge_txt), "huge.txt")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": csrf},
    )
    assert big_res.status_code in (400, 413)
