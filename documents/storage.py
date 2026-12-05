from pathlib import Path

from django.conf import settings


def _backend() -> str:
    return getattr(settings, 'DOCUMENT_STORAGE_BACKEND', 'local')


def _local_root() -> Path:
    root = Path(settings.DOCUMENT_LOCAL_ROOT).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _local_file(storage_path: str) -> Path:
    root = _local_root()
    target = (root / storage_path).resolve()
    if target != root and root not in target.parents:
        raise ValueError('Invalid storage path')
    return target


def _supabase():
    from .supabase_client import get_bucket_name, get_supabase_client

    return get_supabase_client(), get_bucket_name()


def upload_document_bytes(storage_path: str, data: bytes, content_type: str) -> None:
    if _backend() == 'local':
        path = _local_file(storage_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return

    client, bucket = _supabase()
    client.storage.from_(bucket).upload(
        path=storage_path,
        file=data,
        file_options={'content-type': content_type, 'upsert': 'false'},
    )


def download_document_bytes(storage_path: str) -> bytes:
    if _backend() == 'local':
        return _local_file(storage_path).read_bytes()

    client, bucket = _supabase()
    return client.storage.from_(bucket).download(storage_path)


def delete_document_bytes(storage_path: str) -> None:
    if _backend() == 'local':
        try:
            _local_file(storage_path).unlink()
        except FileNotFoundError:
            pass
        return

    client, bucket = _supabase()
    client.storage.from_(bucket).remove([storage_path])
