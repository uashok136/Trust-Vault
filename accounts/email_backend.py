"""Django email backend that delivers mail through the Brevo transactional API.

Brevo's HTTP API is used instead of SMTP: it avoids blocked outbound mail ports,
keeps a pooled/keep-alive connection for lower latency, and authenticates with a
single API key instead of an SMTP login/password pair.
"""

from __future__ import annotations

import atexit
import logging
import threading
import time
from email.utils import parseaddr

import httpx
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.core.mail.backends.base import BaseEmailBackend

logger = logging.getLogger(__name__)

BREVO_ENDPOINT = 'https://api.brevo.com/v3/smtp/email'
RETRY_STATUS_CODES = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 3

_client: httpx.Client | None = None
_client_lock = threading.Lock()


def _get_client() -> httpx.Client:
    global _client
    if _client is None or _client.is_closed:
        with _client_lock:
            if _client is None or _client.is_closed:
                _client = httpx.Client(
                    timeout=getattr(settings, 'BREVO_TIMEOUT', 15),
                    limits=httpx.Limits(
                        max_connections=20,
                        max_keepalive_connections=10,
                        keepalive_expiry=30.0,
                    ),
                    headers={
                        'accept': 'application/json',
                        'content-type': 'application/json',
                    },
                )
    return _client


def _close_client() -> None:
    global _client
    if _client is not None:
        _client.close()
        _client = None


atexit.register(_close_client)


def _parse_address(value: str, default_name: str = 'TrustVault') -> dict:
    name, email = parseaddr(value or '')
    return {'email': (email or '').strip(), 'name': (name or default_name).strip()}


class BrevoEmailBackend(BaseEmailBackend):
    """Send Django ``EmailMessage`` objects through ``POST /v3/smtp/email``."""

    def __init__(self, fail_silently: bool = False, **kwargs):
        super().__init__(fail_silently=fail_silently, **kwargs)
        self.api_key = (getattr(settings, 'BREVO_API_KEY', '') or '').strip()

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def send_messages(self, email_messages) -> int:
        if not email_messages:
            return 0
        if not self.api_key:
            if not self.fail_silently:
                raise ImproperlyConfigured('BREVO_API_KEY is not configured.')
            logger.error('Brevo email skipped: BREVO_API_KEY is not configured.')
            return 0

        sent = 0
        for message in email_messages:
            try:
                self._send(message)
                sent += 1
            except Exception:
                if not self.fail_silently:
                    raise
                logger.exception('Brevo API delivery failed for %s', message.to)
        return sent

    def _send(self, message) -> None:
        recipients = [addr for addr in (message.to or []) if addr]
        if not recipients:
            return

        payload = self._build_payload(message)
        headers = {'api-key': self.api_key}
        last_error: Exception | None = None

        for attempt in range(MAX_ATTEMPTS):
            try:
                response = _get_client().post(BREVO_ENDPOINT, json=payload, headers=headers)
            except httpx.TransportError as exc:
                last_error = exc
                if attempt < MAX_ATTEMPTS - 1:
                    time.sleep(0.25 * (2 ** attempt))
                    continue
                raise

            if response.status_code in (200, 201, 202):
                return

            if response.status_code in RETRY_STATUS_CODES and attempt < MAX_ATTEMPTS - 1:
                time.sleep(0.25 * (2 ** attempt))
                continue

            raise RuntimeError(
                f'Brevo API rejected the message with HTTP {response.status_code}: '
                f'{response.text[:500]}'
            )

        if last_error is not None:
            raise last_error

    @staticmethod
    def _build_payload(message) -> dict:
        text_content = None
        html_content = None

        if message.content_subtype == 'html':
            html_content = message.body
        else:
            text_content = message.body

        for content, mimetype in message.alternatives:
            if mimetype == 'text/html' and html_content is None:
                html_content = content
            elif mimetype == 'text/plain' and text_content is None:
                text_content = content

        from_email = message.from_email or settings.DEFAULT_FROM_EMAIL
        payload: dict = {
            'sender': _parse_address(from_email),
            'to': [{'email': address} for address in message.to if address],
            'subject': message.subject or '',
        }

        if message.cc:
            payload['cc'] = [{'email': address} for address in message.cc if address]
        if message.bcc:
            payload['bcc'] = [{'email': address} for address in message.bcc if address]
        if message.reply_to:
            payload['replyTo'] = _parse_address(message.reply_to[0])

        payload['textContent'] = text_content or ''
        if html_content:
            payload['htmlContent'] = html_content

        if message.extra_headers:
            payload['headers'] = dict(message.extra_headers)

        return payload
