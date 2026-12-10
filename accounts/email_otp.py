import hashlib
import hmac
import secrets
from django.conf import settings
from django.core.cache import cache


def _norm_email(email: str) -> str:
    return (email or '').strip().lower()


def _otp_hash(email: str, code: str) -> str:
    salt = getattr(settings, 'SECRET_KEY', 'salt')
    return hashlib.sha256(f'email-otp:{salt}:{_norm_email(email)}:{code}'.encode('utf-8')).hexdigest()


def issue_email_otp(email: str, purpose: str = 'login', ttl: int = 600) -> str:
    email_n = _norm_email(email)
    code = f"{secrets.randbelow(10**6):06d}"
    cache.set(f'emailotp:{purpose}:{email_n}', _otp_hash(email_n, code), timeout=ttl)
    cache.set(f'emailotp_attempts:{purpose}:{email_n}', 0, timeout=ttl)
    return code


def invalidate_email_otp(email: str, purpose: str = 'login') -> None:
    email_n = _norm_email(email)
    cache.delete(f'emailotp:{purpose}:{email_n}')
    cache.delete(f'emailotp_attempts:{purpose}:{email_n}')


def verify_email_otp(email: str, code: str, purpose: str = 'login', max_attempts: int = 5) -> bool:
    email_n = _norm_email(email)
    key = f'emailotp:{purpose}:{email_n}'
    attempts_key = f'emailotp_attempts:{purpose}:{email_n}'
    expected = cache.get(key)
    if not expected:
        return False
    attempts = int(cache.get(attempts_key, 0)) + 1
    cache.set(attempts_key, attempts, timeout=600)
    if attempts > max_attempts:
        cache.delete(key)
        return False
    ok = hmac.compare_digest(expected, _otp_hash(email_n, ''.join(ch for ch in (code or '') if ch.isdigit())))
    if ok:
        cache.delete(key)
        cache.delete(attempts_key)
    return ok
