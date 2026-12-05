from .models import Document, DocumentShare


def is_admin(user) -> bool:
    return bool(user and user.is_authenticated and user.is_superuser)


def is_owner(user, document: Document) -> bool:
    return bool(user and user.is_authenticated and document.owner_id == user.id)


def can_manage_document(user, document: Document) -> bool:
    """Only the document's owner or a system admin may share, revoke, or delete."""
    return is_owner(user, document) or is_admin(user)


def get_effective_permission(user, document: Document) -> str | None:
    """
    Return 'OWNER', 'DOWNLOAD', 'VIEW', or None.
    Note: Admins do NOT bypass document access unless they own or were shared the file.
    """
    if not user or not user.is_authenticated:
        return None
    if document.owner_id == user.id:
        return 'OWNER'
    share = (
        DocumentShare.objects.filter(document=document, shared_with=user)
        .values_list('permission', flat=True)
        .first()
    )
    return share


def can_view_document(user, document: Document) -> bool:
    return get_effective_permission(user, document) in (
        'OWNER',
        DocumentShare.Permission.VIEW,
        DocumentShare.Permission.DOWNLOAD,
    )


def can_download_document(user, document: Document) -> bool:
    return get_effective_permission(user, document) in (
        'OWNER',
        DocumentShare.Permission.DOWNLOAD,
    )
