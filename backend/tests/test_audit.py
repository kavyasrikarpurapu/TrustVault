"""Hard gate G5: Tamper-evident hash-chained audit logging and verification tests."""

import io

import sqlalchemy as sa

from app.extensions import db
from app.models import AuditLog
from app.services.audit_service import verify_audit_chain
from tests.conftest import login_user, promote_to_admin, register_user, sample_pdf_bytes


def test_g5_audit_completeness_immutability_and_tamper_detection(app, make_client):
    alice = make_client()
    bob = make_client()
    ra = register_user(alice, "Alice", "alice@example.com")
    assert ra.status_code == 201, ra.get_data(as_text=True)
    rb = register_user(bob, "Bob", "bob@example.com")
    assert rb.status_code == 201, rb.get_data(as_text=True)
    _, alice_csrf = login_user(alice, "alice@example.com")
    _, bob_csrf = login_user(bob, "bob@example.com")

    # Upload, share, view, download, revoke, delete, logout
    up_res = alice.post(
        "/api/documents/upload",
        data={"file": (io.BytesIO(sample_pdf_bytes()), "audit_target.pdf")},
        content_type="multipart/form-data",
        headers={"X-CSRFToken": alice_csrf},
    )
    assert up_res.status_code == 201, up_res.get_data(as_text=True)
    doc_id = up_res.get_json()["document"]["id"]

    share_res = alice.post(
        f"/api/documents/{doc_id}/share",
        json={"recipient_email": "bob@example.com", "permission": "VIEW"},
        headers={"X-CSRFToken": alice_csrf},
    )
    assert share_res.status_code == 201, share_res.get_data(as_text=True)
    perm_id = share_res.get_json()["permission"]["id"]

    # Bob views (SUCCESS) and tries to download (FAILURE -> PERMISSION_DENIED)
    assert bob.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.get(f"/api/documents/{doc_id}/download").status_code == 403

    assert alice.delete(f"/api/documents/{doc_id}/share/{perm_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    assert alice.delete(f"/api/documents/{doc_id}", headers={"X-CSRFToken": alice_csrf}).status_code == 200
    assert alice.post("/api/auth/logout", headers={"X-CSRFToken": alice_csrf}).status_code == 200

    # No API endpoint permits modifying or deleting audit entries
    assert bob.put("/api/audit/my", json={"action": "FAKE"}, headers={"X-CSRFToken": bob_csrf}).status_code in (404, 405)
    assert bob.delete("/api/audit/my", headers={"X-CSRFToken": bob_csrf}).status_code in (404, 405)
    assert bob.delete(f"/api/audit/documents/{doc_id}", headers={"X-CSRFToken": bob_csrf}).status_code in (404, 405)

    with app.app_context():
        entries = AuditLog.query.order_by(AuditLog.id.asc()).all()
        actions = [(e.action, e.status) for e in entries]
        assert ("USER_REGISTERED", "SUCCESS") in actions
        assert ("LOGIN", "SUCCESS") in actions
        assert ("DOCUMENT_UPLOADED", "SUCCESS") in actions
        assert ("DOCUMENT_SHARED", "SUCCESS") in actions
        assert ("DOCUMENT_VIEWED", "SUCCESS") in actions
        assert ("PERMISSION_DENIED", "FAILURE") in actions
        assert ("DOCUMENT_REVOKED", "SUCCESS") in actions
        assert ("DOCUMENT_DELETED", "SUCCESS") in actions
        assert ("LOGOUT", "SUCCESS") in actions

        report = verify_audit_chain()
        assert report["valid"] is True
        assert report["anchor_status"] == "VALID"

        # 1. Tamper with a stored hash -> verification MUST fail
        target_id = entries[2].id
        original_hash = entries[2].current_hash
        db.session.execute(
            sa.text("UPDATE audit_logs SET current_hash = :h WHERE id = :id"),
            {"h": "f" * 64, "id": target_id},
        )
        db.session.commit()
        assert verify_audit_chain()["valid"] is False

        # Restore hash and re-verify
        db.session.execute(
            sa.text("UPDATE audit_logs SET current_hash = :h WHERE id = :id"),
            {"h": original_hash, "id": target_id},
        )
        db.session.commit()
        restored_report = verify_audit_chain()
        assert restored_report["valid"] is True, restored_report

        # 2. Reorder two rows by swapping their timestamps -> verification MUST fail
        e3_id, e3_ts = entries[2].id, entries[2].timestamp
        e4_id, e4_ts = entries[3].id, entries[3].timestamp
        db.session.execute(
            sa.text("UPDATE audit_logs SET timestamp = :ts WHERE id = :id"),
            {"ts": e4_ts, "id": e3_id},
        )
        db.session.execute(
            sa.text("UPDATE audit_logs SET timestamp = :ts WHERE id = :id"),
            {"ts": e3_ts, "id": e4_id},
        )
        db.session.commit()
        assert verify_audit_chain()["valid"] is False

        # Restore timestamps
        db.session.execute(
            sa.text("UPDATE audit_logs SET timestamp = :ts WHERE id = :id"),
            {"ts": e3_ts, "id": e3_id},
        )
        db.session.execute(
            sa.text("UPDATE audit_logs SET timestamp = :ts WHERE id = :id"),
            {"ts": e4_ts, "id": e4_id},
        )
        db.session.commit()
        assert verify_audit_chain()["valid"] is True

        # 3. Delete a middle audit record -> verification MUST fail
        db.session.execute(sa.text("DELETE FROM audit_logs WHERE id = :id"), {"id": e4_id})
        db.session.commit()
        tamper_report = verify_audit_chain()
        assert tamper_report["valid"] is False

    # Verify /api/audit/verify reflects tampering to ADMIN
    promote_to_admin(app, "bob@example.com")
    verify_res = bob.get("/api/audit/verify")
    assert verify_res.status_code == 200
    assert verify_res.get_json()["valid"] is False
