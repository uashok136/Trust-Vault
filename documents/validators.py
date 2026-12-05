import os
import re

from django.conf import settings
from django.core.exceptions import ValidationError

ALLOWED_FILE_TYPES = {
    '.pdf': 'application/pdf',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.txt': 'text/plain',
    '.md': 'text/markdown',
    '.csv': 'text/csv',
    '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
}

INLINE_SAFE_MIME_TYPES = {
    'application/pdf',
    'image/png',
    'image/jpeg',
    'image/webp',
    'text/plain',
    'text/markdown',
    'text/csv',
}


def sanitize_filename(filename: str) -> str:
    """Strip directory paths, control chars, and quotes to prevent path/header injection."""
    base = os.path.basename((filename or '').replace('\\', '/'))
    cleaned = re.sub(r'[\x00-\x1f\x7f"<>:|?*]', '_', base).strip('. ')
    return cleaned[:200] or 'document'


def validate_uploaded_file(uploaded_file) -> tuple[str, str, bytes]:
    """
    Validate file size, extension, magic bytes, and return
    (sanitized_filename, canonical_content_type, file_bytes).
    """
    if uploaded_file is None:
        raise ValidationError('Please select a file to upload.')

    if uploaded_file.size <= 0:
        raise ValidationError('Uploaded file cannot be empty.')

    if uploaded_file.size > settings.MAX_UPLOAD_SIZE_BYTES:
        max_mb = settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
        raise ValidationError(f'File exceeds the maximum allowed size of {max_mb} MB.')

    clean_name = sanitize_filename(uploaded_file.name)
    _, ext = os.path.splitext(clean_name.lower())

    if ext not in ALLOWED_FILE_TYPES:
        allowed_list = ', '.join(sorted(ALLOWED_FILE_TYPES.keys()))
        raise ValidationError(f'Unsupported file type "{ext}". Allowed types: {allowed_list}.')

    data = uploaded_file.read()
    if len(data) == 0:
        raise ValidationError('Uploaded file cannot be empty.')
    if len(data) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise ValidationError('File exceeds the maximum allowed size.')

    canonical_mime = ALLOWED_FILE_TYPES[ext]
    _verify_magic_bytes(ext, data)
    return clean_name, canonical_mime, data


def _verify_magic_bytes(ext: str, data: bytes) -> None:
    if ext == '.pdf' and not data.startswith(b'%PDF-'):
        raise ValidationError('File content does not match PDF signature.')
    if ext == '.png' and not data.startswith(b'\x89PNG\r\n\x1a\n'):
        raise ValidationError('File content does not match PNG signature.')
    if ext in ('.jpg', '.jpeg') and not data.startswith(b'\xff\xd8\xff'):
        raise ValidationError('File content does not match JPEG signature.')
    if ext == '.webp' and not (data.startswith(b'RIFF') and data[8:12] == b'WEBP'):
        raise ValidationError('File content does not match WebP signature.')
    if ext in ('.docx', '.xlsx') and not data.startswith(b'PK\x03\x04'):
        raise ValidationError('File content does not match Office OpenXML archive signature.')
    if ext in ('.txt', '.md', '.csv'):
        try:
            data.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValidationError('Text files must be valid UTF-8 encoded text.') from exc
