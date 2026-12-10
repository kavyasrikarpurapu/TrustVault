# CipherNest Threat Model (`THREATS.md`)

> **CipherNest – Secure Document Management & Sharing Platform** — *Your Documents. Your Access. Your Control.*

## 1. Asset Identification
1. **Private Document Contents**: Files uploaded by owners stored in private object storage (`StorageService`).
2. **Document Metadata & Sharing Grants**: PostgreSQL records in `documents` and `document_permissions` defining ownership and `VIEW` vs `DOWNLOAD` privileges.
3. **User Credentials & Server Sessions**: Salted password hashes (`users.password_hash`) and active session hashes (`user_sessions.token_hash`).
4. **Tamper-Evident Audit Trail**: Hash-chained `audit_logs` records and external HMAC-SHA256 anchor checkpoints.
5. **Cryptographic Secrets**: `SECRET_KEY` (Flask cookie signing), `AUDIT_ANCHOR_HMAC_KEY`, and object storage credentials.

---

## 2. Threat Actors
- **Unauthenticated External Attacker**: Probes public endpoints, attempts credential stuffing, CSRF, or unauthenticated file access.
- **Authenticated Malicious User (Horizontal/Vertical Insider)**: Holds a valid `USER` account and attempts IDOR, permission escalation, download bypass on `VIEW`-only shares, or post-revocation access.
- **Compromised Client / Malicious Uploader**: Attempts to upload polyglots, executables, SVG/HTML XSS payloads, oversized files, or path traversal filenames.
- **Database / Infrastructure Compromiser**: Gains direct SQL read/write access to PostgreSQL to forge permissions or rewrite/truncate audit logs.

---

## 3. Attack Surfaces & Trust Boundaries
- **Trust Boundary 1 (Browser <-> Flask API)**: Everything coming from the React SPA (JSON payloads, URL IDs, HTTP headers, filenames, MIME headers) is **untrusted**. Authorization, input validation, and CSRF checks execute exclusively on Flask.
- **Trust Boundary 2 (Flask API <-> PostgreSQL)**: Parameterized SQLAlchemy queries, CHECK constraints, partial unique indexes, and row-level locks (`FOR SHARE` / `FOR UPDATE` / advisory locks) enforce state integrity.
- **Trust Boundary 3 (Flask API <-> Private Object Storage)**: Storage buckets have zero public ACLs and never expose signed or public URLs directly to browsers; Flask streams bytes strictly after fresh DB authorization.
- **Trust Boundary 4 (PostgreSQL <-> External Audit Anchor)**: Periodic HMAC-signed checkpoints leave PostgreSQL to detect history rewriting or tail truncation.

---

## 4. Detailed Threat Analysis

### 4.1 Insecure Direct Object Reference (IDOR)
- **Description**: Attacker guesses or substitutes another user's document UUID or permission UUID in API URLs or payloads.
- **Possible Attack**: Authenticated User B calls `GET /api/documents/<user_a_doc_id>/download` or `DELETE /api/documents/<user_a_doc_id>`.
- **Security Mitigation**: UUID primary keys combined with mandatory 7-step fresh PostgreSQL authorization (`authorize_document_access`) on every endpoint; strangers receive `404 Document not found or access denied` to prevent existence enumeration.
- **Backend Implementation**: [authorization.py](file:///c:/TrustVault/backend/app/services/authorization.py) (`authorize_document_access`), [documents.py](file:///c:/TrustVault/backend/app/routes/documents.py).
- **Automated Test**: `test_g1_no_unauthorized_access` in [test_permissions.py](file:///c:/TrustVault/backend/tests/test_permissions.py) and `test_sql_injection_attempts_safely_handled` in [test_security.py](file:///c:/TrustVault/backend/tests/test_security.py).

### 4.2 Unauthorized Downloads (VIEW-Only Bypass)
- **Description**: Recipient granted `VIEW` attempts to download the original file directly via backend API.
- **Possible Attack**: User B ignores UI hiding of the download button and sends `GET /api/documents/<id>/download`.
- **Security Mitigation**: `authorize_document_access(..., operation=OP_DOWNLOAD)` verifies `active_perm.permission == "DOWNLOAD"`; `VIEW` grants are rejected with `403` and logged as `PERMISSION_DENIED`.
- **Backend Implementation**: [authorization.py](file:///c:/TrustVault/backend/app/services/authorization.py), [documents.py](file:///c:/TrustVault/backend/app/routes/documents.py) (`download_document`).
- **Automated Test**: `test_g3_view_vs_download_permission_enforcement` in [test_permissions.py](file:///c:/TrustVault/backend/tests/test_permissions.py).

### 4.3 Session Hijacking & Stale Session Replay
- **Description**: Attacker captures a session cookie or reuses a cookie after logout or expiration.
- **Possible Attack**: Replaying `trustvault_session` cookie after user logs out or after `expires_at` passes.
- **Security Mitigation**: Cookies carry `HttpOnly`, `SameSite`, and `Secure` (production) flags; no tokens in `localStorage`. Every request validates an opaque token hash against `user_sessions` in PostgreSQL (`is_valid()` checks `revoked_at IS NULL` and `expires_at > now`).
- **Backend Implementation**: [__init__.py](file:///c:/TrustVault/backend/app/__init__.py) (`load_user`), [auth.py](file:///c:/TrustVault/backend/app/routes/auth.py) (`login`, `logout`), [models.py](file:///c:/TrustVault/backend/app/models.py) (`UserSession`).
- **Automated Test**: `test_register_login_logout_and_session_revocation` and `test_expired_server_session_rejected` in [test_auth.py](file:///c:/TrustVault/backend/tests/test_auth.py).

### 4.4 Cross-Site Request Forgery (CSRF)
- **Description**: Malicious third-party site triggers state-changing requests using the victim's browser cookies.
- **Possible Attack**: Cross-origin form or `fetch` posts to `/api/documents/<id>/share` or `/api/auth/logout`.
- **Security Mitigation**: Flask-WTF `CSRFProtect` enforces `X-CSRFToken` validation on all mutating HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`), paired with `SameSite` cookies and strict single-origin CORS (`FRONTEND_URL`).
- **Backend Implementation**: [__init__.py](file:///c:/TrustVault/backend/app/__init__.py) (`csrf`, `cors`, `handle_csrf_error`), [auth.py](file:///c:/TrustVault/backend/app/routes/auth.py) (`get_csrf_token`).
- **Automated Test**: `test_csrf_required_on_mutating_endpoints` in [test_auth.py](file:///c:/TrustVault/backend/tests/test_auth.py).

### 4.5 SQL Injection
- **Description**: Attacker injects SQL syntax in email, search query, document ID, or audit filters.
- **Possible Attack**: Submitting `' OR '1'='1' --` in login email, user search, or document UUID path.
- **Security Mitigation**: All queries use SQLAlchemy ORM parameterized bindings (`ilike`, `filter_by`, bound `:param`), strict UUID parsing (`parse_uuid`), and enum/ISO validation before querying.
- **Backend Implementation**: [security.py](file:///c:/TrustVault/backend/app/utils/security.py) (`parse_uuid`), [auth.py](file:///c:/TrustVault/backend/app/routes/auth.py), [audit.py](file:///c:/TrustVault/backend/app/routes/audit.py).
- **Automated Test**: `test_sql_injection_attempts_safely_handled` in [test_security.py](file:///c:/TrustVault/backend/tests/test_security.py).

### 4.6 Path Traversal
- **Description**: Attacker uploads a filename containing `../../` or crafts storage key paths to read/overwrite arbitrary server files.
- **Possible Attack**: Uploading `../../etc/passwd.txt` or `..\config.py`.
- **Security Mitigation**: Display filenames are stripped and sanitized via `sanitize_filename` (`secure_filename`), storage keys are server-generated UUID hex strings (`generate_storage_key`), and `_safe_local_path` verifies `root in candidate.parents`.
- **Backend Implementation**: [security.py](file:///c:/TrustVault/backend/app/utils/security.py) (`sanitize_filename`), [storage_service.py](file:///c:/TrustVault/backend/app/services/storage_service.py) (`_safe_local_path`).
- **Automated Test**: `test_upload_valid_pdf_and_storage_isolation` in [test_documents.py](file:///c:/TrustVault/backend/tests/test_documents.py).

### 4.7 Malicious File Uploads
- **Description**: Attacker uploads executables, active HTML/SVG XSS files, spoofed MIME headers, corrupted archives, or oversized payloads.
- **Possible Attack**: Renaming `payload.html` to `payload.pdf` with `Content-Type: application/pdf`.
- **Security Mitigation**: Strict extension allowlist (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.csv`, `.docx`), size cap (`MAX_CONTENT_LENGTH` + `MAX_UPLOAD_BYTES`), magic-byte and structural verification (`Pillow.verify()`, PDF header/EOF, UTF-8/no-NUL check, DOCX zip structure & uncompressed size cap), plus `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox` on inline views.
- **Backend Implementation**: [security.py](file:///c:/TrustVault/backend/app/utils/security.py) (`validate_file_content`), [documents.py](file:///c:/TrustVault/backend/app/routes/documents.py) (`upload_document`, `_stream_authorized_document`).
- **Automated Test**: `test_reject_invalid_extension_spoofed_mime_and_oversized_files` in [test_documents.py](file:///c:/TrustVault/backend/tests/test_documents.py).

### 4.8 Permission Escalation
- **Description**: Regular user attempts to self-assign `ADMIN` during signup, share/revoke/delete another user's document, or access `/api/admin/*`.
- **Possible Attack**: Sending `"role": "ADMIN"` to `/api/auth/register` or calling `POST /api/documents/<id>/share` as a recipient.
- **Security Mitigation**: `register` hardcodes `role="USER"`; `OP_SHARE` and `OP_DELETE` require `document.owner_id == actor.id`; `@admin_required` enforces `current_user.role == "ADMIN"` and logs failures. Even `ADMIN` cannot silently view/download private files without an explicit share.
- **Backend Implementation**: [auth.py](file:///c:/TrustVault/backend/app/routes/auth.py), [authorization.py](file:///c:/TrustVault/backend/app/services/authorization.py), [admin.py](file:///c:/TrustVault/backend/app/routes/admin.py).
- **Automated Test**: `test_role_escalation_on_registration_blocked` ([test_auth.py](file:///c:/TrustVault/backend/tests/test_auth.py)), `test_g4_owner_only_control` ([test_permissions.py](file:///c:/TrustVault/backend/tests/test_permissions.py)), `test_admin_rbac_policies_and_privacy_boundaries` ([test_security.py](file:///c:/TrustVault/backend/tests/test_security.py)).

### 4.9 Revocation Bypass
- **Description**: Revoked recipient reuses an earlier endpoint URL, browser cache, or stale cached permission state.
- **Possible Attack**: User B bookmarks `/api/documents/<id>/download` before revocation and retries immediately after owner revokes.
- **Security Mitigation**: Zero permission caching; zero public or pre-signed storage URLs; every request executes a fresh PostgreSQL query; responses include `Cache-Control: no-store, no-cache, must-revalidate, private`.
- **Backend Implementation**: [authorization.py](file:///c:/TrustVault/backend/app/services/authorization.py) (`revoke_permission_atomically`, `authorize_document_access`), [documents.py](file:///c:/TrustVault/backend/app/routes/documents.py).
- **Automated Test**: `test_g2_immediate_revocation` in [test_revocation.py](file:///c:/TrustVault/backend/tests/test_revocation.py).

### 4.10 Concurrent Request Vulnerabilities (TOCTOU)
- **Description**: A recipient's download request races with the owner's revocation transaction, or two concurrent shares create duplicate active grants, or concurrent audit writes fork the hash chain.
- **Possible Attack**: Parallel `/download` requests during `DELETE /share/<id>`; parallel `POST /share` calls; parallel audit inserts.
- **Security Mitigation**: PostgreSQL row-level locking (`SELECT ... FOR UPDATE` on mutations, `SELECT ... FOR SHARE` on views/downloads), partial unique index `uq_active_doc_recipient` on `(document_id, shared_with_id) WHERE is_active = true`, and `pg_advisory_xact_lock` serializing audit chain appends.
- **Backend Implementation**: [authorization.py](file:///c:/TrustVault/backend/app/services/authorization.py), [models.py](file:///c:/TrustVault/backend/app/models.py), [audit_service.py](file:///c:/TrustVault/backend/app/services/audit_service.py).
- **Automated Test**: `test_concurrent_access_and_revocation_consistency` in [test_revocation.py](file:///c:/TrustVault/backend/tests/test_revocation.py) and duplicate share check in [test_permissions.py](file:///c:/TrustVault/backend/tests/test_permissions.py).

### 4.11 Audit Log Tampering & Database Compromise
- **Description**: Malicious insider or compromised DB account alters, deletes, inserts, or reorders `audit_logs` rows.
- **Possible Attack**: Running `UPDATE` or `DELETE` on `audit_logs` or deleting the tail of the table.
- **Security Mitigation**: No API endpoints exist to update or delete audit logs; every record embeds `id`, immutable fields, monotonic timestamp, and `previous_hash` inside `current_hash` (SHA-256); periodic HMAC-SHA256 checkpoints are anchored outside the `audit_logs` table to detect tail truncation.
- **Backend Implementation**: [audit_service.py](file:///c:/TrustVault/backend/app/services/audit_service.py) (`record_audit_event`, `verify_audit_chain`, `_emit_external_anchor`).
- **Automated Test**: `test_g5_audit_completeness_immutability_and_tamper_detection` in [test_audit.py](file:///c:/TrustVault/backend/tests/test_audit.py).

---

## 5. Residual Risks & Honest Limitations
1. **Full Database + Local Host Compromise**: Hash chaining in PostgreSQL detects partial edits, deletions, and reordering, **but hash chaining alone cannot prevent a database administrator with full DBA/host privileges from rewriting the entire chain from `id = 1`**. External anchoring mitigates this only when checkpoints are pushed to an independent write-once remote store (e.g., S3 Object Lock / external SIEM webhook) inaccessible to the DB admin.
2. **In-Flight Streaming Window**: Because Flask streams document bytes after committing the authorization check, a revocation occurring *after* streaming has already begun cannot unsend bytes already written to the client's TCP socket. Once a recipient legitimately views or downloads bytes, client-side screen capture or local saving cannot be technically prevented.
3. **Cross-Site Cookie Configuration**: Hosting frontend (`vercel.app`) and backend (`onrender.com`) on different domains requires `SESSION_COOKIE_SECURE=true` and `SESSION_COOKIE_SAMESITE=None` over HTTPS; browsers with strict third-party cookie blocking may restrict cross-site cookies unless a custom domain/subdomain (`api.yourdomain.com` + `app.yourdomain.com`) is used.
4. **PDF JavaScript / Active Content**: Structural header/EOF checks confirm valid PDF framing, not full deep sanitization of embedded PDF actions; serving inline views with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff` isolates execution risk from the CipherNest origin.
