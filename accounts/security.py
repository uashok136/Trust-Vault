import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass

from django.conf import settings


def _b32_encode(raw: bytes) -> str:
    return base64.b32encode(raw).decode('utf-8').rstrip('=')


def _b32_decode(secret: str) -> bytes:
    s = (secret or '').strip().upper().replace(' ', '')
    padding = '=' * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s + padding, casefold=True)


def generate_totp_secret() -> str:
    return _b32_encode(os.urandom(20))


def totp_now(secret: str, for_time: int | None = None, interval: int = 30, digits: int = 6) -> str:
    if for_time is None:
        for_time = int(time.time())
    counter = int(for_time // interval)
    key = _b32_decode(secret)
    msg = struct.pack('>Q', counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    if not secret or not code:
        return False
    code = ''.join(ch for ch in str(code).strip() if ch.isdigit())
    if len(code) != 6:
        return False
    now = int(time.time())
    for w in range(-window, window + 1):
        if hmac.compare_digest(totp_now(secret, for_time=now + (w * 30)), code):
            return True
    return False


def build_otpauth_uri(user, secret: str, issuer: str | None = None) -> str:
    issuer = issuer or getattr(settings, 'OTP_TOTP_ISSUER', 'TrustVault')
    label = f"{issuer}:{user.get_username()}"
    from urllib.parse import quote
    return (
        f"otpauth://totp/{quote(label)}?secret={secret}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )


def generate_backup_codes(count: int = 10) -> list[str]:
    codes = []
    for _ in range(count):
        codes.append(secrets.token_hex(4) + '-' + secrets.token_hex(4))
    return codes


def hash_backup_code(code: str) -> str:
    salt = getattr(settings, 'SECRET_KEY', 'salt')
    normalized = ''.join(ch for ch in (code or '').lower() if ch.isalnum())
    return hashlib.sha256(f'{salt}:{normalized}'.encode('utf-8')).hexdigest()


def hash_backup_codes(codes: list[str]) -> list[str]:
    return [hash_backup_code(c) for c in codes]


def verify_backup_code(stored_hashes: list[str], code: str) -> tuple[bool, list[str]]:
    if not stored_hashes or not code:
        return False, stored_hashes
    target = hash_backup_code(code)
    remaining = []
    matched = False
    for h in stored_hashes:
        if not matched and hmac.compare_digest(h, target):
            matched = True
            continue
        remaining.append(h)
    return matched, remaining
