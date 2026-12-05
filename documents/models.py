import uuid

from django.conf import settings
from django.db import models


class Document(models.Model):
    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='owned_documents',
    )
    title = models.CharField(max_length=255)
    original_filename = models.CharField(max_length=255)
    storage_path = models.CharField(
        max_length=500,
        unique=True,
    )
    content_type = models.CharField(max_length=100)
    file_size = models.PositiveBigIntegerField()
    uploaded_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-uploaded_at']

    def __str__(self):
        return self.title

    @property
    def human_size(self) -> str:
        size = float(self.file_size or 0)
        for unit in ('B', 'KB', 'MB', 'GB'):
            if size < 1024 or unit == 'GB':
                return f'{size:.0f} {unit}' if unit == 'B' else f'{size:.1f} {unit}'
            size /= 1024
        return f'{size:.1f} GB'


class DocumentShare(models.Model):
    class Permission(models.TextChoices):
        VIEW = 'VIEW', 'View Only'
        DOWNLOAD = 'DOWNLOAD', 'View & Download'

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False,
    )
    document = models.ForeignKey(
        Document,
        on_delete=models.CASCADE,
        related_name='shares',
    )
    shared_with = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='shared_documents',
    )
    granted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='granted_shares',
    )
    permission = models.CharField(
        max_length=16,
        choices=Permission.choices,
        default=Permission.VIEW,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-updated_at']
        constraints = [
            models.UniqueConstraint(
                fields=['document', 'shared_with'],
                name='unique_document_share',
            ),
        ]

    def __str__(self):
        return f'{self.document.title} -> {self.shared_with.username} ({self.permission})'
