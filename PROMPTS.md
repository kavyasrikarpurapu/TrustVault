# TrustVault – AI-Assisted Engineering Log (`PROMPTS.md`)

This log documents the real development progression of TrustVault, including architectural decisions, issues caught during verification, fixes applied, and lessons learned. No fabricated history or unrun test results are recorded here.

---

## Stage 1: Project Architecture & Scaffolding
- **Goal**: Establish the modular Flask + PostgreSQL + React/Vite architecture with clean separation between routes, authorization services, storage services, audit logging, and security utilities.
- **Decisions**:
  - Kept `migrations/` at `TrustVault/migrations/` and wired `MIGRATIONS_DIR` explicitly in `backend/config.py` and `backend/app/__init__.py`.
  - Separated `StorageService` into private S3-compatible object storage (`s3`) and isolated local storage (`local_private`), ensuring zero public storage URLs are ever exposed.
  - Configured `backend/tests/` to require a real PostgreSQL `TEST_DATABASE_URL` rather than falling back to SQLite so row-level locking and partial unique indexes are tested authentically.

## Stage 2: Database Models & Migrations
- **Goal**: Define normalized SQLAlchemy models (`User`, `UserSession`, `Document`, `DocumentPermission`, `AuditLog`, `AuthAttempt`) and initial Alembic migration.
- **Security Design Catch**:
  - Realized that hard-deleting `Document` rows with `ondelete="SET NULL"` or `CASCADE` on `AuditLog.document_id` would either erase audit history or mutate `document_id` to `NULL`, breaking the SHA-256 hash chain for earlier `DOCUMENT_UPLOADED` / `DOCUMENT_VIEWED` entries.
  - **Fix**: Implemented soft-delete (`is_deleted`, `deleted_at`) on `Document` while permanently deleting the file bytes from private object storage and revoking all active `DocumentPermission` rows atomically. `AuditLog.document_id` retains `ondelete="RESTRICT"` so historical hashes never break.

## Stage 3: Authentication, Server-Side Sessions & Security Utilities
- **Goal**: Implement registration, login, logout, password hashing (`scrypt`), DB-backed rate limiting, CSRF protection, and server-side sessions.
- **Decisions**:
  - Added `user_sessions` table storing SHA-256 hashes of opaque session tokens; `load_user` validates `revoked_at IS NULL` and `expires_at > utc_now()` on every request so logout/expiration immediately invalidates stolen cookies.
  - Built magic-byte + structural file validation (`Pillow.verify()`, PDF `%PDF-` / `%%EOF`, UTF-8/no-NUL text checks, DOCX zip verification) independent of client MIME headers.

## Stage 4: Authorization Engine, Immediate Revocation & Tamper-Evident Audit Chain
- **Goal**: Build `authorization.py`, `sharing.py`, and `audit_service.py` with PostgreSQL concurrency safety.
- **Decisions**:
  - `authorize_document_access` expires cached ORM state and acquires `SELECT ... FOR SHARE` on reads and `SELECT ... FOR UPDATE` on mutations (`share`, `revoke`, `delete`).
  - Strangers (zero permission record) and non-existent document IDs both return `404` to prevent document existence enumeration; revoked or insufficient-level recipients receive `403`.
  - `audit_service.py` uses PostgreSQL `pg_advisory_xact_lock` to serialize audit chain appends, preventing concurrent hash-chain forks and avoiding `nextval` rollback gaps, and writes HMAC-SHA256 external anchor checkpoints to detect tail truncation.

## Stage 5: React + Vite Enterprise SaaS Frontend
- **Goal**: Implement all 10 required pages (`Landing`, `Register`, `Login`, `Dashboard`, `My Documents`, `Shared With Me`, `Upload Document`, `Share & Revoke`, `Audit Logs`, `Admin Console`) plus `DocumentViewerModal`.
- **Verification**: Installed 94 npm dependencies and verified `npm run build` passes cleanly (1,687 modules transformed, `dist/` built in 6.05s).

## Stage 6: Automated Pytest Suite & Pre-Run Verification
- **Goal**: Implement G1–G5 tests plus session expiration, CSRF, brute-force, concurrent revocation, SQLi, and admin RBAC tests.
- **Issue Caught**: While checking `FlaskClient.get_cookie` against Werkzeug 3.1.8, discovered Werkzeug's `Cookie` dataclass exposes `.key` rather than `.name` (`http.cookiejar.Cookie` style).
- **Fix**: Updated `test_auth.py` and `test_revocation.py` to use `cookie.key` and verified `pytest --collect-only` collects all 15 tests cleanly.
## Stage 7: Private Supabase Storage Integration
- **Goal**: Add `STORAGE_BACKEND=supabase` using the official Supabase Python SDK (`supabase` / `storage3`) targeting the private `trustvault-documents` bucket without generating public URLs or exposing credentials to React.
- **Security Catch**:
  - Noticed credentials had been pasted into `backend/.env.example` (tracked by Git) with masked `••••` bullets in `SUPABASE_SERVICE_ROLE_KEY`, and no `backend/.env` existed yet.
  - **Fix**: Restored `backend/.env.example` to safe template placeholders, created gitignored `backend/.env` with `STORAGE_BACKEND=supabase` and `SUPABASE_BUCKET=trustvault-documents`, added explicit validation in `StorageService._get_supabase_bucket()` to reject missing/masked keys, and added unit + E2E tests in `backend/tests/test_supabase_storage.py`.
- **Verified**: `test_supabase_storage_service_unit_roundtrip` and `test_supabase_storage_rejects_missing_or_masked_credentials` passed via `pytest`. Full HTTP E2E tests (`test_supabase_http_upload_view_download_and_immediate_revocation`) remain ready to execute as soon as a live PostgreSQL `TEST_DATABASE_URL` is configured.
