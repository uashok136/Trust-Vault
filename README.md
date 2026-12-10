# TrustVault

TrustVault is a secure, server-enforced document-sharing application built with **Django 6.1**, **PostgreSQL**, and **Supabase Storage** (optional for local development). Documents are private by default, permission levels are checked on every request, revocations take effect immediately, and every security-relevant action is recorded in an append-only, hash-chained audit trail.

---

## Security guarantees

| Gate | Guarantee | Implementation |
|---|---|---|
| **G1** | Server-side authorization on every request. UUID document IDs are not a security boundary; permissions are. | `documents/permissions.py` is the single source of truth. Unauthorized document-scoped requests return **404** (never 403) so the API does not reveal whether a document exists. `ACCESS_DENIED` events are still audited. |
| **G2** | Revocation is immediate. | No Supabase signed or public URLs are ever issued. Bytes stream through Django with `Cache-Control: no-store, no-cache, must-revalidate, private`. A revoked `DocumentShare` row is deleted transactionally and the next request is denied. |
| **G3** | Permission levels are enforced. | `VIEW` can open `/view/` for inline-safe types but receives 404 on `/download/`. Non-previewable types (DOCX/XLSX) are not served by `/view/`, closing the download bypass. `DOWNLOAD` can view and download. Only owners/admins can manage shares. |
| **G4** | Owner-only management, with least-privilege admins. | Sharing, revoking, and deleting require `can_manage_document()` (owner or superuser). Superusers can manage any document but **cannot read file bytes** unless they own the document or were explicitly shared it. Django admin for documents and shares is read-only, so ownership and storage paths cannot be silently reassigned. |
| **G5** | Complete, tamper-evident audit trail. | Append-only `AuditLog` with `sequence`, `prev_hash`, and SHA-256 `entry_hash`. No foreign keys are used, so deleting a user/document cannot mutate history. ORM/Admin mutations are blocked and PostgreSQL installs a `BEFORE UPDATE OR DELETE` trigger. `verify_chain()` and `manage.py verify_audit_chain` verify continuity and integrity. |

Additional controls:

- Upload allowlist plus magic-byte verification (`documents/validators.py`); HTML/SVG/JS are rejected.
- Filename sanitization prevents path traversal and `Content-Disposition` header injection.
- Login throttling (15 failures / 5 minutes per IP + username) backed by a shared database cache in production.
- Safe `?next=` redirect validation, CSRF protection on every state-changing endpoint, `HttpOnly`/`SameSite` cookies, HTTPS/HSTS in production.
- Validated client IP extraction for audit records (proxy headers trusted only when configured).
- Production fail-closed guard (`ENFORCE_PROD_CONFIG=True`) for `DEBUG`, database, and storage settings.

See [`THREATS.md`](THREATS.md) for the full threat model and [`PROMPTS.md`](PROMPTS.md) for the engineering decision log.

---

## Local development

Requirements: Python 3.12+ (tested on 3.13/3.14), pip, and optionally Docker for Postgres.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env`. For local development, the defaults use SQLite and local disk storage:

```
DEBUG=True
DOCUMENT_STORAGE_BACKEND=local
DOCUMENT_LOCAL_ROOT=./media/documents
```

`SECRET_KEY` or `DJANGO_SECRET_KEY` is accepted. Apply migrations and run:

```powershell
python manage.py migrate
python manage.py runserver
```

Open <http://127.0.0.1:8000/> and create an account. To grant admin access:

```powershell
python manage.py createsuperuser
```

### Using PostgreSQL locally

Set a Postgres URL and migrate:

```
DATABASE_URL=postgresql://user:password@127.0.0.1:5432/trustvault
DB_SSLMODE=disable
```

The Postgres-only append-only trigger and its test run automatically when the database vendor is PostgreSQL.

---

## Tests and verification

```powershell
python manage.py check
python manage.py makemigrations --check --dry-run
python manage.py test --verbosity 2
python manage.py verify_audit_chain
```

The suite covers G1–G5, upload validation, authentication, CSRF, rate limiting, audit scoping, and client IP handling. CI runs the suite against PostgreSQL so the database trigger is exercised.

Audit integrity can be checked at any time; a non-zero exit code means the chain is broken:

```powershell
python manage.py verify_audit_chain
```

---

## Production deployment

### Render (recommended)

[`render.yaml`](render.yaml) provisions a web service and PostgreSQL database. After creating the Blueprint:

1. Set `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, and confirm `SUPABASE_BUCKET_NAME`.
2. Create a **private** Supabase Storage bucket (public access disabled).
3. Set `ALLOWED_HOSTS` and `CSRF_TRUSTED_ORIGINS` only if you use a custom domain; Render's generated hostname is added automatically.

The build command runs `collectstatic`, `migrate`, and `createcachetable` (needed for the shared login-throttle cache). The service starts with Gunicorn and health checks `/healthz/`.

### Manual host (Railway, Fly.io, VPS)

Set at minimum:

```
DEBUG=False
SECRET_KEY=<long random value>
ALLOWED_HOSTS=<your-domain>
CSRF_TRUSTED_ORIGINS=https://<your-domain>
DATABASE_URL=postgresql://...
DOCUMENT_STORAGE_BACKEND=supabase
SUPABASE_URL=https://<project>.supabase.co
SUPABASE_SECRET_KEY=<service-role key>
SUPABASE_BUCKET_NAME=<private bucket>
USE_DB_CACHE=True
TRUST_PROXY_HEADERS=True
ENFORCE_PROD_CONFIG=True
BREVO_API_KEY=<brevo-api-key>
DEFAULT_FROM_EMAIL=TrustVault <verified-sender@example.com>
```

Build and start:

```bash
pip install -r requirements.txt
python manage.py collectstatic --noinput
python manage.py migrate --noinput
python manage.py createcachetable
gunicorn config.wsgi:application --bind 0.0.0.0:$PORT
```

`ENFORCE_PROD_CONFIG=True` refuses to boot if `DEBUG` is on, no Postgres `DATABASE_URL` is set, or document storage is not Supabase. This prevents accidentally running production with local disk storage or SQLite.

### Supabase storage

- Bucket must be **private**.
- Only the server-side service/secret key is used; it is never exposed to the browser.
- Documents are stored under server-generated paths (`<owner_id>/<doc_id>/<uuid4>`), and all reads go through Django.

### Email (Brevo API)

Transactional email (verification, password reset, and sign-in codes) is delivered
over Brevo's HTTPS API using a single `BREVO_API_KEY`; no SMTP host/port/login is
used. Verify a sender address/domain in Brevo and set it in `DEFAULT_FROM_EMAIL`.
In production, `ENFORCE_PROD_CONFIG=True` refuses to boot without both values.
Test the setup with `python manage.py send_test_email you@example.com`.

---

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` / `DJANGO_SECRET_KEY` | required in production | Django cryptographic secret. |
| `DEBUG` | `True` | Must be `False` in production. |
| `ALLOWED_HOSTS` | local defaults | Comma-separated hostnames. |
| `CSRF_TRUSTED_ORIGINS` | empty | Comma-separated HTTPS origins. |
| `DATABASE_URL` | SQLite | Postgres connection URL in production. |
| `DB_SSLMODE` | `require` | Postgres SSL mode (URL query overrides). |
| `DB_CONN_MAX_AGE` | `600` | Persistent DB connection age. |
| `DOCUMENT_STORAGE_BACKEND` | `local` (`supabase` when `DEBUG=False`) | Storage backend. |
| `DOCUMENT_LOCAL_ROOT` | `./media/documents` | Local disk storage root. |
| `SUPABASE_URL` | empty | Supabase project URL. |
| `SUPABASE_SECRET_KEY` | empty | Server-side service/secret key. |
| `SUPABASE_BUCKET_NAME` | empty | Private bucket name. |
| `BREVO_API_KEY` | empty (required in production) | Brevo transactional email API key. |
| `DEFAULT_FROM_EMAIL` | `TrustVault <no-reply@trustvault.local>` | Verified Brevo sender address. |
| `BREVO_TIMEOUT` | `15` | Brevo API request timeout in seconds. |
| `USE_DB_CACHE` | `True` when `DEBUG=False` | Shared database cache for throttling. |
| `TRUST_PROXY_HEADERS` | `True` when `DEBUG=False` | Trust `X-Forwarded-*` from the proxy. |
| `TRUSTED_PROXY_COUNT` | `1` | Number of trusted proxy hops used to select the client IP from `X-Forwarded-For`. |
| `ENFORCE_PROD_CONFIG` | `False` | Fail closed on insecure production config. |
| `MAX_UPLOAD_SIZE_BYTES` | `10485760` (10 MB) | Maximum upload size. |
| `SECURE_SSL_REDIRECT` | `True` when `DEBUG=False` | Force HTTPS (health check exempt). |
| `LOG_LEVEL` | `INFO` | Root logger level. |

---

## Project layout

```
accounts/      Registration, login, logout, rate limiting, Brevo email backend
audit/         Append-only hash-chained audit log, IP handling, verification command
config/        Settings, URLs, health check, error handlers
documents/     Models, permissions, upload validators, storage backends, views
templates/     Accessible UI, error pages
.github/       CI (PostgreSQL test suite + production config check)
render.yaml    Render deployment blueprint
THREATS.md     Threat model and residual limitations
PROMPTS.md     Engineering decision log
```

## Supported uploads

PDF, PNG, JPG/JPEG, WEBP, TXT, MD, CSV, DOCX, XLSX — maximum 10 MB (configurable). Files are validated by extension, size, magic bytes, and UTF-8 decoding for text formats. Inline preview is limited to safe MIME types with a strict Content Security Policy.

## License

Private project. Do not redistribute.
