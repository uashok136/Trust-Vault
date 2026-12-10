"""
Django settings for config project.
"""
import importlib.util
import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ('1', 'true', 'yes', 'on')


DEBUG = _env_bool('DEBUG', default=True)

SECRET_KEY = os.getenv('SECRET_KEY') or os.getenv('DJANGO_SECRET_KEY')
if not SECRET_KEY:
    if DEBUG:
        SECRET_KEY = 'django-insecure-local-dev-only-set-secret-key-in-env'
    else:
        raise ValueError('SECRET_KEY environment variable must be set when DEBUG is False.')

_raw_hosts = os.getenv('ALLOWED_HOSTS', '127.0.0.1,localhost' if DEBUG else '')
ALLOWED_HOSTS = [h.strip() for h in _raw_hosts.split(',') if h.strip()]

_raw_csrf_origins = os.getenv('CSRF_TRUSTED_ORIGINS', '')
CSRF_TRUSTED_ORIGINS = [o.strip() for o in _raw_csrf_origins.split(',') if o.strip()]

INSTALLED_APPS = [
    'accounts',
    'documents',
    'audit',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
]
if importlib.util.find_spec('whitenoise') is not None and not DEBUG:
    MIDDLEWARE.append('whitenoise.middleware.WhiteNoiseMiddleware')

MIDDLEWARE += [
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'


def _database_config_from_url(database_url: str) -> dict:
    parsed = urlparse(database_url)
    scheme = parsed.scheme.lower()
    if scheme in ('postgres', 'postgresql', 'pgsql'):
        query = parse_qs(parsed.query)
        sslmode = query.get('sslmode', [os.getenv('DB_SSLMODE', 'require')])[0]
        return {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': unquote(parsed.path.lstrip('/')),
            'USER': unquote(parsed.username or ''),
            'PASSWORD': unquote(parsed.password or ''),
            'HOST': parsed.hostname or '',
            'PORT': str(parsed.port or 5432),
            'CONN_MAX_AGE': int(os.getenv('DB_CONN_MAX_AGE', '600')),
            'OPTIONS': {'sslmode': sslmode},
        }
    raise ValueError(f'Unsupported DATABASE_URL scheme: {scheme}')


DATABASE_URL = os.getenv('DATABASE_URL', '').strip()
if DATABASE_URL:
    DATABASES = {'default': _database_config_from_url(DATABASE_URL)}
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STORAGES = {
    'default': {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
    },
    'staticfiles': {
        'BACKEND': 'django.contrib.staticfiles.storage.StaticFilesStorage',
    },
}
if importlib.util.find_spec('whitenoise') is not None and not DEBUG:
    STORAGES['staticfiles'] = {
        'BACKEND': 'whitenoise.storage.CompressedManifestStaticFilesStorage',
    }

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Security & Session Hardening
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_AGE = 60 * 60 * 8  # 8 hours
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = 'Lax'
X_FRAME_OPTIONS = 'DENY'
SECURE_CONTENT_TYPE_NOSNIFF = True

if not DEBUG:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = _env_bool('SECURE_SSL_REDIRECT', default=True)
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
    SECURE_HSTS_SECONDS = 31536000
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

# Upload & Storage Limits
MAX_UPLOAD_SIZE_BYTES = int(os.getenv('MAX_UPLOAD_SIZE_BYTES', str(10 * 1024 * 1024)))
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_SIZE_BYTES + (1024 * 1024)
FILE_UPLOAD_MAX_MEMORY_SIZE = MAX_UPLOAD_SIZE_BYTES

# ---- Email (Brevo transactional API; API key only) ---------------------------
# Deliver via Brevo's HTTPS API instead of SMTP. Only BREVO_API_KEY is needed,
# which avoids SMTP ports, SMTP logins, and per-message TLS handshakes.
EMAIL_BACKEND = os.getenv('EMAIL_BACKEND', 'accounts.email_backend.BrevoEmailBackend')
BREVO_API_KEY = os.getenv('BREVO_API_KEY', '').strip()
BREVO_TIMEOUT = int(os.getenv('BREVO_TIMEOUT', '15'))
DEFAULT_FROM_EMAIL = os.getenv('DEFAULT_FROM_EMAIL', 'TrustVault <no-reply@trustvault.local>')
SERVER_EMAIL = os.getenv('SERVER_EMAIL', DEFAULT_FROM_EMAIL)
PASSWORD_RESET_TIMEOUT = int(os.getenv('PASSWORD_RESET_TIMEOUT', str(60 * 60)))  # 1 hour
EMAIL_VERIFICATION_TIMEOUT = int(os.getenv('EMAIL_VERIFICATION_TIMEOUT', str(60 * 60 * 24)))  # 24 hours
REQUIRE_EMAIL_VERIFICATION = _env_bool('REQUIRE_EMAIL_VERIFICATION', default=not DEBUG)
# Optional: enable secondary TOTP 2FA. Email verification is the primary mail-based auth.
REQUIRE_MFA_FOR_ALL_USERS = _env_bool('REQUIRE_MFA_FOR_ALL_USERS', default=False)

LOGIN_URL = 'login'
LOGIN_REDIRECT_URL = 'document_list'
LOGOUT_REDIRECT_URL = 'login'

# ---- Document storage backend -------------------------------------------------
# Local disk is used for development/tests; production must use the private
# Supabase bucket so files survive deploys and never become publicly reachable.
DOCUMENT_STORAGE_BACKEND = os.getenv(
    'DOCUMENT_STORAGE_BACKEND', 'local' if DEBUG else 'supabase'
).strip().lower()
DOCUMENT_LOCAL_ROOT = Path(
    os.getenv('DOCUMENT_LOCAL_ROOT', str(BASE_DIR / 'media' / 'documents'))
)

# ---- Cache --------------------------------------------------------------------
# DB-backed cache in production so login throttling is shared across workers.
if _env_bool('USE_DB_CACHE', default=not DEBUG):
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
            'LOCATION': 'trustvault_cache',
        }
    }
else:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    }

# ---- Reverse proxy / deployment ----------------------------------------------
TRUST_PROXY_HEADERS = _env_bool('TRUST_PROXY_HEADERS', default=not DEBUG)
TRUSTED_PROXY_COUNT = int(os.getenv('TRUSTED_PROXY_COUNT', '1'))

_render_host = os.getenv('RENDER_EXTERNAL_HOSTNAME', '').strip()
if _render_host:
    if _render_host not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(_render_host)
    _render_origin = f'https://{_render_host}'
    if _render_origin not in CSRF_TRUSTED_ORIGINS:
        CSRF_TRUSTED_ORIGINS.append(_render_origin)

SECURE_REDIRECT_EXEMPT = [r'^healthz/?$']
SECURE_REFERRER_POLICY = 'same-origin'
SECURE_CROSS_ORIGIN_OPENER_POLICY = 'same-origin'

# Fail closed rather than silently running an insecure configuration.
if _env_bool('ENFORCE_PROD_CONFIG', default=False):
    if DEBUG:
        raise ValueError('DEBUG must be False when ENFORCE_PROD_CONFIG is enabled.')
    if not ALLOWED_HOSTS:
        raise ValueError('ALLOWED_HOSTS is required in production.')
    if not DATABASE_URL:
        raise ValueError('DATABASE_URL is required in production.')
    if DOCUMENT_STORAGE_BACKEND != 'supabase':
        raise ValueError('Persistent Supabase storage is required in production.')
    if not BREVO_API_KEY:
        raise ValueError('BREVO_API_KEY is required in production.')
    if not os.getenv('DEFAULT_FROM_EMAIL', '').strip():
        raise ValueError('DEFAULT_FROM_EMAIL is required in production.')
    _missing_supabase = [
        name
        for name in ('SUPABASE_URL', 'SUPABASE_SECRET_KEY', 'SUPABASE_BUCKET_NAME')
        if not os.getenv(name, '').strip()
    ]
    if _missing_supabase:
        raise ValueError(
            'Missing required Supabase settings: ' + ', '.join(_missing_supabase)
        )

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'simple': {'format': '[{levelname}] {asctime} {name}: {message}', 'style': '{'},
    },
    'handlers': {
        'console': {'class': 'logging.StreamHandler', 'formatter': 'simple'},
    },
    'root': {
        'handlers': ['console'],
        'level': os.getenv('LOG_LEVEL', 'INFO'),
    },
}
