# AI Prompts & Engineering Decision Log

This log records real bugs, security gaps, and architectural corrections made while building TrustVault with AI assistance, and how each was caught and fixed.

---

### 1. Broken `SECRET_KEY` environment lookup (`config/settings.py`)
- **What happened**: The initial settings passed a hard-coded key string to `os.getenv()` instead of an environment variable name, so `SECRET_KEY` resolved to `None`.
- **How it was caught & fixed**: Found during a security review before sessions and deployment were wired. Settings now read `SECRET_KEY` with a `DJANGO_SECRET_KEY` fallback, fail fast when `DEBUG=False`, and default to SQLite/local storage only in development.

### 2. Rejecting Supabase signed URLs in favor of a server-side streaming proxy (`documents/views.py`, `documents/storage.py`)
- **What happened**: The natural Supabase approach is to issue a time-limited signed URL for views and downloads.
- **Why that fails G2**: A signed URL bypasses Django until it expires, so revoking a colleague's access does not take effect immediately.
- **How it was fixed**: No signed or public URLs are used. The bucket stays private and every view/download streams through Django via `download_document_bytes()`, re-checking `DocumentShare` on each request with `Cache-Control: no-store` headers.

### 3. `AuditLog` foreign keys conflicted with append-only enforcement (`audit/models.py`, migrations)
- **What happened**: `AuditLog` initially used `on_delete=SET_NULL` for document/actor/target. Adding a PostgreSQL `BEFORE UPDATE OR DELETE` trigger caused document deletion to fail, because Django issued `UPDATE audit_auditlog SET document_id = NULL`.
- **How it was fixed**: Removed all foreign keys from `AuditLog` and stored immutable snapshots (`actor_user_id_snapshot`, `actor_username`, `document_id_snapshot`, `document_title_snapshot`, `target_user_id_snapshot`, `target_username`). Deleting a document or user no longer touches audit rows, and history remains intact.

### 4. Django 6.1 removed `timezone.utc` (`audit/models.py`)
- **What happened**: The test suite failed with `AttributeError: module 'django.utils.timezone' has no attribute 'utc'` inside `AuditLog.canonical_payload()`.
- **How it was fixed**: Switched to Python's `datetime.timezone.utc` for canonical timestamp serialization so the hash payload is stable across Django versions.

### 5. Global `X-Frame-Options: DENY` broke the same-origin preview (`documents/views.py`)
- **What happened**: After adding strict frame protection, the inline document preview stopped rendering.
- **How it was fixed**: Kept `X_FRAME_OPTIONS = 'DENY'` globally, applied `@xframe_options_sameorigin` only to the inline file endpoint, and set `frame-ancestors 'self'` in that endpoint's CSP.

### 6. Denials leaked document existence through 403 responses (`documents/views.py`, `documents/permissions.py`)
- **What happened**: Returning 403 for unauthorized document-scoped requests let an attacker distinguish "exists but forbidden" from "does not exist".
- **How it was fixed**: All document-scoped authorization failures now return **404** while still writing an `ACCESS_DENIED` audit entry. The single exception is the audit filter endpoint, where a 403 is returned for an explicitly supplied foreign document ID.

### 7. Cross-case username collision allowed sharing with the wrong person (`accounts/forms.py`, `documents/views.py`)
- **What happened**: Share lookups used `username__iexact`, so sharing with `alice` could resolve to a different user registered as `Alice`.
- **How it was fixed**: Registration now rejects case-insensitive username/email duplicates, and sharing uses an exact `username=` lookup with a clear "user not found" message.

### 8. Spoofable audit IPs and Postgres `inet` crashes (`audit/services.py`)
- **What happened**: Trusting `X-Forwarded-For` unconditionally let clients forge the IP recorded in the audit trail; unvalidated values could also break a Postgres address column.
- **How it was fixed**: `get_client_ip()` ignores proxy headers unless `TRUST_PROXY_HEADERS=True`, selects the client hop using `TRUSTED_PROXY_COUNT`, validates it with `ipaddress.ip_address()`, and falls back to a validated `REMOTE_ADDR` or `None`.

### 9. Login throttling was per-worker with `LocMemCache` (`config/settings.py`, `accounts/views.py`)
- **What happened**: In production, LocMemCache is per process, so multiple Gunicorn workers each allowed the full failure quota.
- **How it was fixed**: Production uses `DatabaseCache` (`USE_DB_CACHE=True`) so the throttle is shared across workers. The deployment build runs `createcachetable`; tests keep LocMemCache for isolation.

### 10. Test session message bleed and a single-row chain-gap edge case (`accounts/tests/`, `audit/tests/`, `documents/tests/`)
- **What happened**:
  1. Reusing one Django test client across `force_login()` calls carried flash messages from one user's response into the next user's assertions.
  2. The sequence-gap test initially logged only one event before deleting it, leaving an empty table where `verify_chain()` correctly returned `True`.
- **How it was fixed**: Tests use isolated `Client()` instances or explicit logouts per user, and the gap test records `LOGIN` + `UPLOAD` before deleting sequence `#1` to prove that `#2` exposes the gap.

### 11. Stored XSS and header injection through uploads (`documents/validators.py`, `documents/views.py`)
- **What happened**: Allowing arbitrary extensions or trusting the client-supplied MIME type enabled `.html`/`.svg` script uploads and CR/LF header injection through filenames.
- **How it was fixed**: Added an extension allowlist, magic-byte verification, UTF-8 validation for text formats, `sanitize_filename()`, `X-Content-Type-Options: nosniff`, and a strict CSP on inline responses.

### 12. Empty uploads returned 200 because the form rejected them first (`documents/views.py`)
- **What happened**: An empty file made `DocumentUploadForm` invalid before `validate_uploaded_file()` ran, so the view rendered the form with a 200 instead of the intended 400.
- **How it was fixed**: Invalid POST submissions now render with status 400, keeping validation responses consistent for empty, oversized, and disallowed uploads.

### 13. `VIEW`-only users could obtain DOCX/XLSX bytes through `/view/` (`documents/views.py`)
- **What happened**: The view endpoint streamed any allowed MIME type with `Content-Disposition: inline`. For non-renderable formats like DOCX/XLSX, browsers download the response, effectively giving `VIEW`-only users download access and bypassing G3.
- **How it was fixed**: `/view/` now only serves `INLINE_SAFE_MIME_TYPES`. Non-previewable documents return 404 there (with an audited denial when the requester lacks download permission), while owners and `DOWNLOAD` recipients use `/download/`.

### 14. Brevo SMTP relay replaced with the Brevo transactional API (`accounts/email_backend.py`)
- **What happened**: Email verification, password reset, and sign-in codes used Django's SMTP backend with a Brevo SMTP key, which needs an SMTP login/password pair and a mail-friendly port (Render Free blocks 465/587).
- **How it was fixed**: A custom `BrevoEmailBackend` posts to `https://api.brevo.com/v3/smtp/email` with only `BREVO_API_KEY`, reuses a pooled keep-alive HTTP client, and retries transient failures. SMTP settings, the SMTP diagnostic endpoint, and the `EMAIL_TEST_TOKEN` were removed; production now fails closed without a Brevo API key and verified sender.
