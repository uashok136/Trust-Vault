import hashlib
import json
import uuid
from datetime import timezone as datetime_timezone

from django.db import models
from django.utils import timezone


class AuditAction(models.TextChoices):
    LOGIN = 'LOGIN', 'Login'
    LOGIN_FAILED = 'LOGIN_FAILED', 'Login Failed'
    LOGOUT = 'LOGOUT', 'Logout'
    UPLOAD = 'UPLOAD', 'Upload'
    SHARE = 'SHARE', 'Share'
    REVOKE = 'REVOKE', 'Revoke'
    VIEW = 'VIEW', 'View'
    DOWNLOAD = 'DOWNLOAD', 'Download'
    DELETE = 'DELETE', 'Delete'
    ACCESS_DENIED = 'ACCESS_DENIED', 'Access Denied'
    PASSWORD_RESET_REQUEST = 'PASSWORD_RESET_REQUEST', 'Password Reset Requested'
    PASSWORD_RESET_COMPLETE = 'PASSWORD_RESET_COMPLETE', 'Password Reset Complete'


class AuditLogQuerySet(models.QuerySet):
    def update(self, **kwargs):
        raise PermissionError('AuditLog is append-only and cannot be updated.')

    def delete(self):
        raise PermissionError('AuditLog is append-only and cannot be deleted.')


class AuditLogManager(models.Manager):
    def get_queryset(self):
        return AuditLogQuerySet(self.model, using=self._db)

    def bulk_update(self, objs, fields, batch_size=None):
        raise PermissionError('AuditLog is append-only and cannot be bulk-updated.')

    def bulk_create(self, objs, *args, **kwargs):
        raise PermissionError(
            'AuditLog is append-only; use record_audit_event() to append entries.'
        )


class AuditLog(models.Model):
    """
    Append-only, hash-chained audit record.

    Deliberately has NO ForeignKeys to User/Document. FK ``on_delete`` behaviour
    issues UPDATE statements when a referenced row is deleted, which the
    append-only Postgres trigger would reject. Identity is stored as immutable
    id + username/title snapshots instead.
    """

    GENESIS_HASH = '0' * 64

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    sequence = models.PositiveBigIntegerField(unique=True, editable=False)

    actor_user_id_snapshot = models.BigIntegerField(null=True, blank=True, db_index=True)
    actor_username = models.CharField(max_length=150, blank=True, default='')

    action = models.CharField(max_length=32, choices=AuditAction.choices, db_index=True)

    document_id_snapshot = models.UUIDField(null=True, blank=True, db_index=True)
    document_title_snapshot = models.CharField(max_length=255, blank=True, default='')

    target_user_id_snapshot = models.BigIntegerField(null=True, blank=True, db_index=True)
    target_username = models.CharField(max_length=150, blank=True, default='')

    metadata = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(default=timezone.now, editable=False, db_index=True)

    prev_hash = models.CharField(max_length=64, editable=False)
    entry_hash = models.CharField(max_length=64, editable=False)

    objects = AuditLogManager()

    class Meta:
        ordering = ['-sequence']
        indexes = [
            models.Index(fields=['document_id_snapshot', '-sequence']),
            models.Index(fields=['actor_user_id_snapshot', '-sequence']),
        ]

    def __str__(self):
        return f'#{self.sequence} {self.actor_username} {self.action}'

    def canonical_payload(self) -> str:
        ts = self.timestamp.astimezone(datetime_timezone.utc).replace(microsecond=0).isoformat()
        payload = {
            'sequence': self.sequence,
            'prev_hash': self.prev_hash,
            'timestamp': ts,
            'actor_id': self.actor_user_id_snapshot or 0,
            'actor_username': self.actor_username or '',
            'action': self.action,
            'document_id': str(self.document_id_snapshot) if self.document_id_snapshot else '',
            'document_title': self.document_title_snapshot or '',
            'target_id': self.target_user_id_snapshot or 0,
            'target_username': self.target_username or '',
            'metadata': self.metadata or {},
            'ip_address': self.ip_address or '',
        }
        return json.dumps(payload, sort_keys=True, separators=(',', ':'))

    def compute_hash(self) -> str:
        return hashlib.sha256(self.canonical_payload().encode('utf-8')).hexdigest()

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise PermissionError('AuditLog is append-only and cannot be modified.')
        if self.timestamp is not None:
            self.timestamp = self.timestamp.replace(microsecond=0)
        if not self.entry_hash:
            self.entry_hash = self.compute_hash()
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise PermissionError('AuditLog is append-only and cannot be deleted.')

    @classmethod
    def verify_chain(cls):
        """
        Verify sequence continuity, prev_hash linking, and SHA-256 integrity
        for every AuditLog record. Returns (is_valid, count, error_message).
        """
        entries = cls.objects.order_by('sequence')
        expected_seq = 1
        expected_prev = cls.GENESIS_HASH
        count = 0

        for entry in entries:
            count += 1
            if entry.sequence != expected_seq:
                return (
                    False,
                    count,
                    f'Sequence gap detected: expected #{expected_seq}, found #{entry.sequence}.',
                )
            if entry.prev_hash != expected_prev:
                return (
                    False,
                    count,
                    f'Broken chain at sequence #{entry.sequence}: prev_hash mismatch.',
                )
            recomputed = entry.compute_hash()
            if entry.entry_hash != recomputed:
                return (
                    False,
                    count,
                    f'Tampered entry detected at sequence #{entry.sequence}: hash mismatch.',
                )
            expected_seq += 1
            expected_prev = entry.entry_hash

        return True, count, None
