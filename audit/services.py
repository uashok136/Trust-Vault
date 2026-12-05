import ipaddress

from django.conf import settings
from django.db import IntegrityError, connection, transaction
from django.utils import timezone

from .models import AuditLog


def _valid_ip(value):
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def get_client_ip(request):
    """
    Resolve a validated client IP.

    Proxy headers are only trusted when TRUST_PROXY_HEADERS is enabled for a
    known deployment. We select the hop immediately before the trusted proxy
    chain using TRUSTED_PROXY_COUNT and validate it, so spoofed/garbage values
    cannot poison the audit trail or crash a Postgres inet column.
    """
    if request is None:
        return None

    remote = _valid_ip(request.META.get('REMOTE_ADDR'))
    if getattr(settings, 'TRUST_PROXY_HEADERS', False):
        forwarded = request.META.get('HTTP_X_FORWARDED_FOR', '')
        hops = [h.strip() for h in forwarded.split(',') if h.strip()]
        if hops:
            trusted_count = max(1, int(getattr(settings, 'TRUSTED_PROXY_COUNT', 1)))
            index = -trusted_count if len(hops) >= trusted_count else 0
            return _valid_ip(hops[index]) or remote
    return remote


def record_audit_event(
    *,
    action: str,
    actor=None,
    actor_username: str = '',
    document=None,
    document_id=None,
    document_title: str = '',
    target_user=None,
    metadata: dict | None = None,
    request=None,
) -> AuditLog:
    """
    Append a tamper-evident AuditLog entry with hash chaining.
    Retries on sequence collision under concurrent writes.
    """
    resolved_actor = actor if (actor is not None and getattr(actor, 'is_authenticated', False)) else None
    resolved_actor_id = resolved_actor.pk if resolved_actor else None
    resolved_actor_name = (
        actor_username or (resolved_actor.username if resolved_actor else 'anonymous')
    )[:150]

    resolved_doc_id = document.pk if document is not None else document_id
    resolved_doc_title = (
        document.title if document is not None else (document_title or '')
    )[:255]

    resolved_target = target_user if (target_user is not None and getattr(target_user, 'pk', None)) else None
    resolved_target_id = resolved_target.pk if resolved_target else None
    resolved_target_name = (resolved_target.username if resolved_target else '')[:150]

    ip_address = get_client_ip(request)
    clean_metadata = dict(metadata or {})

    for attempt in range(5):
        try:
            with transaction.atomic():
                qs = AuditLog.objects.order_by('-sequence')
                if connection.vendor == 'postgresql':
                    qs = qs.select_for_update()
                last_entry = qs.first()

                next_seq = (last_entry.sequence + 1) if last_entry else 1
                prev_hash = last_entry.entry_hash if last_entry else AuditLog.GENESIS_HASH
                now = timezone.now().replace(microsecond=0)

                entry = AuditLog(
                    sequence=next_seq,
                    actor_user_id_snapshot=resolved_actor_id,
                    actor_username=resolved_actor_name,
                    action=action,
                    document_id_snapshot=resolved_doc_id,
                    document_title_snapshot=resolved_doc_title,
                    target_user_id_snapshot=resolved_target_id,
                    target_username=resolved_target_name,
                    metadata=clean_metadata,
                    ip_address=ip_address,
                    timestamp=now,
                    prev_hash=prev_hash,
                )
                entry.entry_hash = entry.compute_hash()
                entry.save()
                return entry
        except IntegrityError:
            if attempt == 4:
                raise
