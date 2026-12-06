"""Hard gate G2 (immediate revocation) and concurrent access vs revocation tests."""

import io
from concurrent.futures import ThreadPoolExecutor

from tests.conftest import login_user, register_user, sample_pdf_bytes


def test_g2_immediate_revocation(make_client):
    alice = make_client()
    bob = make_client()
    register_user(alice, "Alice", "alice@example.com")
    register_user(bob, "Bob", "bob@example.com")
    _, alice_csrf = login_user(alice, "alice@example.com")
    login_user(bob, "bob@example.com")

    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "contract.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    doc_id = up_res.get_json()["document"]["id"]

    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    perm_id = share_res.get_json()["permission"]["id"]

    # Bob can view and download before revocation
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200

    # Alice immediately revokes
    rev_res = alice.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": alice_csrf})
    assert rev_res.status_code == 200
    assert rev_res.get_json()["permission"]["is_active"] is False

    # Every subsequent access by Bob fails immediately
    assert bob.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.get("/api/documents/shared").get_json()["documents"] == []


def test_concurrent_access_and_revocation_consistency(app, make_client):
    alice = make_client()
    bob = make_client()
    register_user(alice, "Alice", "alice@example.com")
    register_user(bob, "Bob", "bob@example.com")
    _, alice_csrf = login_user(alice, "alice@example.com")
    login_user(bob, "bob@example.com")

    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "concurrent.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    doc_id = up_res.get_json()["document"]["id"]

    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    perm_id = share_res.get_json()["permission"]["id"]

    # Run parallel view/download calls concurrently with revocation across separate clients
    bob_cookie = bob.get_cookie("trustvault_session")
    alice_cookie = alice.get_cookie("trustvault_session")

    def bob_download():
        c = make_client()
        c.set_cookie(bob_cookie.key, bob_cookie.value, domain=bob_cookie.domain)
        return c.get(f"/api/documents/{doc_id}/download").status_code

    def alice_revoke():
        c = make_client()
        c.set_cookie(alice_cookie.key, alice_cookie.value, domain=alice_cookie.domain)
        return c.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": alice_csrf}).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_rev = pool.submit(alice_revoke)
        f_dls = [pool.submit(bob_download) for _ in range(3)]
        rev_status = f_rev.result()
        dl_statuses = [f.result() for f in f_dls]

    assert rev_status == 200
    assert all(code in (200, 403) for code in dl_statuses)

    # Crucially, once revocation has completed, ZERO subsequent downloads may succeed
    for _ in range(3):
        assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403
