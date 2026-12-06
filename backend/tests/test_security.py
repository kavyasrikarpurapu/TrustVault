"""SQL injection, IDOR, and Admin RBAC boundary security tests."""

import io

from tests.conftest import login_user, promote_to_admin, register_user, sample_pdf_bytes


def test_sql_injection_attempts_safely_handled(make_client):
    client = make_client()
    register_user(client, "Alice", "alice@example.com")

    # SQL injection in login email
    res, csrf = login_user(client, "' OR '1'='1' --", password="WrongPassword1")
    assert res.status_code == 401

    # Log in legitimately and test SQLi in search and document ID
    _, csrf = login_user(client, "alice@example.com")
    search_res = client.get("/api/auth/users/search?email=%27%20OR%201%3D1--")
    assert search_res.status_code == 200
    assert search_res.get_json()["users"] == []

    idor_res = client.get("/api/documents/' OR 1=1--")
    assert idor_res.status_code == 404


def test_admin_rbac_policies_and_privacy_boundaries(app, make_client):
    alice = make_client()
    admin = make_client()
    ordinary = make_client()

    register_user(alice, "Alice", "alice@example.com")
    register_user(admin, "AdminUser", "admin@example.com")
    register_user(ordinary, "Bob", "bob@example.com")

    promote_to_admin(app, "admin@example.com")

    _, alice_csrf = login_user(alice, "alice@example.com")
    _, admin_csrf = login_user(admin, "admin@example.com")
    login_user(ordinary, "bob@example.com")

    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "hr_salary.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    doc_id = up_res.get_json()["document"]["id"]

    # Ordinary user cannot access admin endpoints
    assert ordinary.get("/api/admin/users").status_code == 403
    assert ordinary.get("/api/admin/documents").status_code == 403
    assert ordinary.get("/api/admin/audit").status_code == 403

    # Admin can inspect system overviews & audit logs
    assert admin.get("/api/admin/users").status_code == 200
    assert admin.get("/api/admin/documents").status_code == 200
    assert admin.get("/api/admin/audit").status_code == 200
    assert admin.get(f"/api/audit/documents/{doc_id}").status_code == 200

    # Admin still cannot silently read/download private file content without an explicit share
    assert admin.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert admin.get(f"/api/documents/{doc_id}/download").status_code == 404

    # Admin CAN revoke an active share under governance policy
    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "VIEW"},
        headers={"X-CSRFToken": alice_csrf},
    )
    perm_id = share_res.get_json()["permission"]["id"]
    assert admin.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": admin_csrf}).status_code == 200
