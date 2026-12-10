# CipherNest – Secure Document Management & Sharing Platform

> **Your Documents. Your Access. Your Control.**

CipherNest is a full-stack, zero-trust document sharing platform built with **React + Vite** and **Python Flask + PostgreSQL**. Every uploaded document is private by default, stored in private object storage without public URLs, authorized freshly against PostgreSQL on every request, immediately revocable, and recorded in a SHA-256 hash-chained audit trail.

---

## Key Features
- **Server-Side Sessions & CSRF Protection**: Salted `scrypt` password hashing, DB-backed `user_sessions` table enabling immediate server-side logout and expiration, `HttpOnly` + `SameSite` cookies, DB-backed auth rate limiting, and Flask-WTF CSRF validation.
- **Private Document Vault**: Strict filename sanitization, magic-byte & structural file verification (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.csv`, `.docx`), opaque UUID storage keys, and backend-proxied `no-store` streaming.
- **Granular Sharing & Immediate Revocation**: Owners search recipients by email and grant `VIEW` (inline preview only) or `DOWNLOAD` (preview + download). PostgreSQL row-level locking (`FOR UPDATE` / `FOR SHARE`) and zero permission caching enforce immediate revocation.
- **Tamper-Evident Audit Trail**: Every security-relevant event and unauthorized failure is appended inside a serialized SHA-256 hash chain (`pg_advisory_xact_lock`) with periodic external HMAC-SHA256 checkpoint anchoring and full chain verification (`/api/audit/verify`).
- **Role-Based Admin Console**: Explicit `ADMIN` policy allowing system user/metadata overview, full audit inspection, and abusive-share revocation without silent read access to private user file contents.

---

## Technology Stack
- **Frontend**: React 19, Vite, React Router DOM, Axios, Lucide React, CSS3
- **Backend**: Python 3.12, Flask 3.1, Flask-SQLAlchemy, Flask-Migrate, Flask-Login, Flask-WTF, Flask-Cors, Werkzeug, Gunicorn
- **Database**: PostgreSQL (`psycopg3` / Neon in production)
- **Storage**: Private Supabase Storage (`trustvault-documents` bucket via `supabase` Python SDK), S3-compatible private storage (`boto3`), or isolated local private directory (`local_private` for dev/test)
- **Testing**: Pytest + Flask test client against a real PostgreSQL test database

---

## Folder Structure
```text
TrustVault/
├── backend/
│   ├── app/
│   │   ├── routes/          # auth.py, documents.py, sharing.py, audit.py, admin.py
│   │   ├── services/        # authorization.py, audit_service.py, storage_service.py
│   │   ├── utils/           # security.py (validation, sanitization, rate limiting)
│   │   ├── __init__.py      # App factory, session loader, CSRF/CORS, /api/health
│   │   ├── extensions.py    # db, migrate, login_manager, csrf, cors
│   │   └── models.py        # User, UserSession, Document, DocumentPermission, AuditLog, AuthAttempt
│   ├── tests/               # conftest.py, test_auth.py, test_documents.py, test_permissions.py,
│   │                        # test_revocation.py, test_audit.py, test_security.py
│   ├── config.py
│   ├── run.py
│   ├── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── components/      # SidebarLayout, ProtectedRoute, DocumentViewerModal
│   │   ├── context/         # AuthContext
│   │   ├── hooks/           # useAuth
│   │   ├── pages/           # Landing, Register, Login, Dashboard, MyDocuments,
│   │   │                    # SharedWithMe, Upload, Share, AuditLogs, AdminDashboard
│   │   ├── services/        # api.js (Axios + in-memory CSRF token)
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── package.json
│   ├── vite.config.js
│   └── vercel.json
├── migrations/              # Alembic / Flask-Migrate directory
├── render.yaml
├── THREATS.md
├── PROMPTS.md
└── README.md
```

---

## Database Schema
- **`users`**: `id` (UUID PK), `username`, `email` (unique), `password_hash`, `role` (`USER` | `ADMIN`), `is_active`, `created_at`
- **`user_sessions`**: `id` (UUID PK), `user_id` (FK -> `users.id`), `token_hash` (unique SHA-256), `ip_address`, `user_agent`, `created_at`, `expires_at`, `revoked_at`
- **`documents`**: `id` (UUID PK), `owner_id` (FK -> `users.id`), `filename`, `storage_key` (unique), `file_type`, `file_extension`, `file_size`, `sha256_checksum`, `is_deleted`, `deleted_at`, `created_at`
- **`document_permissions`**: `id` (UUID PK), `document_id` (FK), `owner_id` (FK), `shared_with_id` (FK), `permission` (`VIEW` | `DOWNLOAD`), `is_active`, `created_at`, `revoked_at`, partial unique index `uq_active_doc_recipient` on `(document_id, shared_with_id) WHERE is_active = true`
- **`audit_logs`**: `id` (BigInt PK), `actor_id` (FK nullable), `action`, `status` (`SUCCESS` | `FAILURE`), `document_id` (FK nullable), `details`, `timestamp`, `previous_hash`, `current_hash` (unique)
- **`auth_attempts`**: `id` (BigInt PK), `scope_key`, `attempted_at`

---

## Local Setup & Commands

### 1. Backend Setup
```powershell
cd c:\TrustVault\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# Edit .env with your PostgreSQL DATABASE_URL and TEST_DATABASE_URL
```

### 2. Database Migrations
```powershell
cd c:\TrustVault\backend
.\.venv\Scripts\flask.exe --app run.py db upgrade
```

### 3. Start Backend
```powershell
cd c:\TrustVault\backend
.\.venv\Scripts\python.exe run.py
```

### 4. Frontend Setup & Start
```powershell
cd c:\TrustVault\frontend
npm install
npm run dev
```

### 5. Run Automated Security Tests (PostgreSQL Required)
```powershell
cd c:\TrustVault\backend
$env:TEST_DATABASE_URL="postgresql+psycopg://postgres:postgres@localhost:5432/trustvault_test"
.\.venv\Scripts\pytest.exe -v
```

---

## Environment Variables
| Variable | Description |
| --- | --- |
| `FLASK_ENV` | `development`, `testing`, or `production` |
| `SECRET_KEY` | Cryptographically random 64-char hex secret for Flask session/CSRF signing |
| `DATABASE_URL` | PostgreSQL connection URI (Neon in production) |
| `TEST_DATABASE_URL` | Separate PostgreSQL URI used by Pytest |
| `FRONTEND_URL` | Exact CORS origin of React app (no trailing slash) |
| `SESSION_COOKIE_SECURE` | `true` in HTTPS production, `false` on local HTTP |
| `SESSION_COOKIE_SAMESITE` | `Lax` (same-site) or `None` (cross-site HTTPS with `Secure=true`) |
| `STORAGE_BACKEND` | `supabase` (private Supabase bucket), `s3`, or `local_private` |
| `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_BUCKET` | Backend-only Supabase Storage settings (`SUPABASE_BUCKET=trustvault-documents`) |
| `S3_BUCKET_NAME`, `S3_ENDPOINT_URL`, `S3_REGION`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | Optional private S3 / Cloudflare R2 credentials |
| `AUDIT_ANCHOR_MODE` | `local_file`, `webhook`, or `disabled` |
| `AUDIT_ANCHOR_HMAC_KEY` | Independent HMAC secret for external anchor signatures |

---

## API Reference
- **Health**: `GET /api/health`
- **Auth**: `GET /api/auth/csrf-token`, `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/users/search?email=...`
- **Documents**: `POST /api/documents/upload`, `GET /api/documents/owned`, `GET /api/documents/shared`, `GET /api/documents/<id>`, `GET /api/documents/<id>/view`, `GET /api/documents/<id>/download`, `DELETE /api/documents/<id>`
- **Sharing**: `POST /api/documents/<id>/share`, `GET /api/documents/<id>/permissions`, `DELETE /api/documents/<id>/share/<permission_id>`
- **Audit**: `GET /api/audit/my`, `GET /api/audit/documents/<id>`, `GET /api/audit/verify`
- **Admin**: `GET /api/admin/users`, `GET /api/admin/documents`, `GET /api/admin/audit`

---

## Security Architecture & Known Limitations
- **Revocation Consistency Guarantee**: Every view/download acquires a PostgreSQL `FOR SHARE` lock on the document and active permission row inside a fresh transaction, while revocation acquires `FOR UPDATE` and commits `is_active=false, revoked_at=UTC_NOW`. Combined with `Cache-Control: no-store` and zero public storage URLs, every request initiated after revocation commits fails immediately.
- **Audit Integrity vs DBA Compromise**: SHA-256 hash chaining detects row edits, deletions, insertions, and reordering; external HMAC-SHA256 anchoring detects tail truncation. Full cryptographic non-repudiation against a compromised host/DBA requires shipping anchors to a separate WORM/remote store (`AUDIT_ANCHOR_MODE=webhook` or S3 Object Lock).
- **Streaming Boundary**: Once authorized bytes are streamed to a client's browser, local saving/screenshots cannot be prevented by HTTP headers alone.

---

## Deployment Guide
1. **Neon PostgreSQL**: Create a Neon project and copy the `postgresql://...` connection string with `sslmode=require`.
2. **Private Object Storage**: Create a private S3 or Cloudflare R2 bucket (block all public access) and generate scoped API credentials.
3. **Render (Backend)**: Deploy using `render.yaml` (`rootDir: backend`, `gunicorn --workers 2 --threads 4 --bind 0.0.0.0:$PORT run:app`), set `DATABASE_URL`, `FRONTEND_URL`, and storage env vars, then run `flask --app run.py db upgrade` in Render Shell.
4. **Vercel (Frontend)**: Deploy `frontend/` with build command `npm run build`, output directory `dist`, and `VITE_API_BASE_URL` pointing to your Render backend URL.
5. **Post-Deploy Verification**: Verify `/api/health` returns `200 OK`, register two ordinary accounts on the live URL, test upload, `VIEW` vs `DOWNLOAD`, immediate revocation, and `/api/audit/verify`.
