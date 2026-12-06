"""Hard gates G1 (no unauthorized access), G3 (VIEW vs DOWNLOAD), and G4 (owner-only control)."""

import io
import uuid

from tests.conftest import login_user, register_user, sample_pdf_bytes


def _setup_two_users_with_doc(make_client):
    alice = make_client()
    bob = make_client()
    register_user(alice, "Alice", "alice@example.com")
    register_user(bob, "Bob", "bob@example.com")
    _, alice_csrf = login_user(alice, "alice@example.com")
    _, bob_csrf = login_user(bob, "bob@example.com")

    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "alice_private.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    assert up_res.status_code == 201
    doc_id = up_res.get_json()["document"]["id"]
    return alice, alice_csrf, bob, bob_csrf, doc_id


def test_g1_no_unauthorized_access(make_client):
    alice, _, bob, _, doc_id = _setup_two_users_with_doc(make_client)
    anon = make_client()

    # Unauthenticated requests must fail with 401
    assert anon.get(f"/api/documents/{doc_id}").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/view").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download").status_code == 401

    # User B has zero permission -> must fail with 404 (no existence leakage)
    assert bob.get(f"/api/documents/{doc_id}").status_code == 404
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 404
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 404

    # Changing document ID to random UUID yields identical 404 response
    random_id = str(uuid.uuid4())
    assert bob.get(f"/api/documents/{random_id}").status_code == 404
    assert bob.get(f"/api/documents/{random_id}/view").status_code == 404


def test_g3_view_vs_download_permission_enforcement(make_client):
    alice, alice_csrf, bob, _, doc_id = _setup_two_users_with_doc(make_client)

    # Share with VIEW permission
    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "VIEW"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_res.status_code == 201
    perm_id = share_res.get_json()["permission"]["id"]

    # Duplicate active share must be rejected
    dup_share = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert dup_share.status_code == 409

    # VIEW succeeds, DOWNLOAD is strictly rejected (403)
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Revoke VIEW and re-share with DOWNLOAD
    assert alice.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    share_dl = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_dl.status_code == 201

    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 200


def test_g4_owner_only_control(make_client):
    alice, alice_csrf, bob, bob_csrf, doc_id = _setup_two_users_with_doc(make_client)
    carol = make_client()
    register_user(carol, "Carol", "carol@example.com")

    # Alice shares with Bob (DOWNLOAD); Bob still must NOT control sharing, revoking, or deleting
    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "DOWNLOAD"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_res.status_code == 201
    bob_perm_id = share_res.get_json()["permission"]["id"]

    # Bob tries to share Alice's doc with Carol -> 403
    assert (
        bob.post(
            f"/api/documents/{doc_id}/share",
            json={"recipient_email": "carol@example.com", "permission": "VIEW"},
            headers={"X-CSRFToken": bob_csrf},
        ).status_code
        == 403
    )

    # Bob tries to list permissions -> 403
    assert bob.get(f"/api/documents/{doc_id}/permissions").status_code == 403

    # Bob tries to revoke permission -> 403
    assert (
        bob.delete(f"/api/documents/{doc_id}/share/{bob_perm_id}", headers={"X-CSRFToken": bob_csrf}).status_code
        == 403
    )

    # Bob tries to delete Alice's document -> 403
    assert bob.delete(f"/api/documents/{doc_id}", headers={"X-CSRFToken": bob_csrf}).status_code == 403
