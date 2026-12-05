import uuid
from urllib.parse import quote

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.clickjacking import xframe_options_sameorigin
from django.views.decorators.http import require_GET, require_POST

from audit.models import AuditAction
from audit.services import record_audit_event
from .forms import DocumentShareForm, DocumentUploadForm
from .models import Document, DocumentShare
from .permissions import (
    can_download_document,
    can_manage_document,
    can_view_document,
    get_effective_permission,
    is_admin,
)
from .storage import delete_document_bytes, download_document_bytes, upload_document_bytes
from .validators import INLINE_SAFE_MIME_TYPES, sanitize_filename, validate_uploaded_file

User = get_user_model()


def _upload_context(form) -> dict:
    return {
        'form': form,
        'max_upload_mb': settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024),
    }


def _apply_no_store_headers(response: HttpResponse, disposition: str, filename: str) -> HttpResponse:
    safe_name = sanitize_filename(filename)
    ascii_name = safe_name.encode('ascii', 'ignore').decode('ascii') or 'document'
    encoded_name = quote(safe_name)
    response['Content-Disposition'] = f'{disposition}; filename="{ascii_name}"; filename*=UTF-8\'\'{encoded_name}'
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
    response['Pragma'] = 'no-cache'
    response['Expires'] = '0'
    return response


@login_required
@require_GET
def document_list_view(request):
    owned_documents = Document.objects.filter(owner=request.user).prefetch_related('shares')
    shared_entries = (
        DocumentShare.objects.filter(shared_with=request.user)
        .select_related('document', 'document__owner')
        .order_by('-updated_at')
    )
    admin_documents = None
    if is_admin(request.user):
        admin_documents = (
            Document.objects.select_related('owner').all()[:200]
        )
    return render(
        request,
        'documents/list.html',
        {
            'owned_documents': owned_documents,
            'shared_entries': shared_entries,
            'admin_documents': admin_documents,
        },
    )


@login_required
def document_upload_view(request):
    if request.method == 'POST':
        form = DocumentUploadForm(request.POST, request.FILES)
        if form.is_valid():
            title = form.cleaned_data['title'].strip()
            uploaded_file = form.cleaned_data['file']
            try:
                clean_name, content_type, data = validate_uploaded_file(uploaded_file)
            except ValidationError as exc:
                form.add_error('file', exc)
                return render(
                    request,
                    'documents/upload.html',
                    _upload_context(form),
                    status=400,
                )

            doc_id = uuid.uuid4()
            storage_path = f'{request.user.id}/{doc_id}/{uuid.uuid4()}'

            try:
                upload_document_bytes(storage_path, data, content_type)
            except Exception:
                messages.error(request, 'Failed to store document in secure storage. Please try again.')
                return render(
                    request,
                    'documents/upload.html',
                    _upload_context(form),
                    status=502,
                )

            try:
                with transaction.atomic():
                    doc = Document.objects.create(
                        id=doc_id,
                        owner=request.user,
                        title=title,
                        original_filename=clean_name,
                        storage_path=storage_path,
                        content_type=content_type,
                        file_size=len(data),
                    )
                    record_audit_event(
                        action=AuditAction.UPLOAD,
                        actor=request.user,
                        document=doc,
                        metadata={'file_size': len(data), 'content_type': content_type},
                        request=request,
                    )
            except Exception:
                try:
                    delete_document_bytes(storage_path)
                except Exception:
                    pass
                raise

            messages.success(request, f'"{doc.title}" uploaded privately.')
            return redirect('document_detail', doc_id=doc.id)
    else:
        form = DocumentUploadForm()

    status = 400 if request.method == 'POST' else 200
    return render(
        request,
        'documents/upload.html',
        _upload_context(form),
        status=status,
    )


@login_required
@require_GET
def document_detail_view(request, doc_id):
    doc = get_object_or_404(Document, pk=doc_id)
    manager = can_manage_document(request.user, doc)
    can_view = can_view_document(request.user, doc)

    if not (manager or can_view):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={'endpoint': 'detail'},
            request=request,
        )
        raise Http404

    effective_perm = get_effective_permission(request.user, doc)
    shares = doc.shares.select_related('shared_with').all() if manager else []
    share_form = DocumentShareForm() if manager else None

    return render(
        request,
        'documents/detail.html',
        {
            'document': doc,
            'effective_permission': effective_perm,
            'can_view': can_view,
            'can_download': can_download_document(request.user, doc),
            'is_manager': manager,
            'shares': shares,
            'share_form': share_form,
            'inline_supported': can_view and doc.content_type in INLINE_SAFE_MIME_TYPES,
        },
    )


@login_required
@require_GET
@xframe_options_sameorigin
def document_view_file(request, doc_id):
    doc = get_object_or_404(Document, pk=doc_id)
    if not can_view_document(request.user, doc):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={'endpoint': 'view'},
            request=request,
        )
        raise Http404

    if doc.content_type not in INLINE_SAFE_MIME_TYPES:
        if not can_download_document(request.user, doc):
            record_audit_event(
                action=AuditAction.ACCESS_DENIED,
                actor=request.user,
                document=doc,
                metadata={'endpoint': 'view', 'reason': 'non_inline_type'},
                request=request,
            )
        raise Http404

    try:
        file_bytes = download_document_bytes(doc.storage_path)
    except Exception:
        return HttpResponse('Unable to retrieve document from storage.', status=502)

    perm = get_effective_permission(request.user, doc)
    record_audit_event(
        action=AuditAction.VIEW,
        actor=request.user,
        document=doc,
        metadata={'permission': perm},
        request=request,
    )

    content_type = doc.content_type
    if content_type.startswith('text/'):
        content_type = f'{content_type}; charset=utf-8'

    response = HttpResponse(file_bytes, content_type=content_type)
    _apply_no_store_headers(response, 'inline', doc.original_filename)
    response['Content-Security-Policy'] = (
        "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; "
        "object-src 'self'; frame-ancestors 'self'"
    )
    return response


@login_required
@require_GET
def document_download_file(request, doc_id):
    doc = get_object_or_404(Document, pk=doc_id)
    if not can_download_document(request.user, doc):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={
                'endpoint': 'download',
                'effective_permission': get_effective_permission(request.user, doc),
            },
            request=request,
        )
        raise Http404

    try:
        file_bytes = download_document_bytes(doc.storage_path)
    except Exception:
        return HttpResponse('Unable to retrieve document from storage.', status=502)

    perm = get_effective_permission(request.user, doc)
    record_audit_event(
        action=AuditAction.DOWNLOAD,
        actor=request.user,
        document=doc,
        metadata={'permission': perm},
        request=request,
    )

    response = HttpResponse(file_bytes, content_type=doc.content_type)
    _apply_no_store_headers(response, 'attachment', doc.original_filename)
    return response


@login_required
@require_POST
def document_share_view(request, doc_id):
    doc = get_object_or_404(Document, pk=doc_id)
    if not can_manage_document(request.user, doc):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={'endpoint': 'share'},
            request=request,
        )
        raise Http404

    form = DocumentShareForm(request.POST)
    if not form.is_valid():
        messages.error(request, 'Invalid share request.')
        return redirect('document_detail', doc_id=doc.id)

    username = form.cleaned_data['username'].strip()
    permission = form.cleaned_data['permission']
    target_user = User.objects.filter(username=username).first()

    if target_user is None:
        messages.error(request, f'User "{username}" was not found.')
        return redirect('document_detail', doc_id=doc.id)

    if target_user.id == doc.owner_id:
        messages.error(request, 'You cannot share a document with its owner.')
        return redirect('document_detail', doc_id=doc.id)

    with transaction.atomic():
        DocumentShare.objects.update_or_create(
            document=doc,
            shared_with=target_user,
            defaults={
                'permission': permission,
                'granted_by': request.user,
            },
        )
        record_audit_event(
            action=AuditAction.SHARE,
            actor=request.user,
            document=doc,
            target_user=target_user,
            metadata={'permission': permission},
            request=request,
        )

    messages.success(request, f'Shared with {target_user.username} ({permission}).')
    return redirect('document_detail', doc_id=doc.id)


@login_required
@require_POST
def document_revoke_view(request, doc_id, user_id):
    doc = get_object_or_404(Document, pk=doc_id)
    if not can_manage_document(request.user, doc):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={'endpoint': 'revoke'},
            request=request,
        )
        raise Http404

    target_user = get_object_or_404(User, pk=user_id)
    with transaction.atomic():
        share = DocumentShare.objects.filter(document=doc, shared_with=target_user).first()
        if share is not None:
            previous_perm = share.permission
            share.delete()
            record_audit_event(
                action=AuditAction.REVOKE,
                actor=request.user,
                document=doc,
                target_user=target_user,
                metadata={'previous_permission': previous_perm},
                request=request,
            )
            messages.success(request, f'Revoked access for {target_user.username} immediately.')
        else:
            messages.info(request, f'{target_user.username} does not have active access.')

    return redirect('document_detail', doc_id=doc.id)


@login_required
@require_POST
def document_delete_view(request, doc_id):
    doc = get_object_or_404(Document, pk=doc_id)
    if not can_manage_document(request.user, doc):
        record_audit_event(
            action=AuditAction.ACCESS_DENIED,
            actor=request.user,
            document=doc,
            metadata={'endpoint': 'delete'},
            request=request,
        )
        raise Http404

    doc_id_snapshot = doc.id
    doc_title_snapshot = doc.title
    storage_path = doc.storage_path

    with transaction.atomic():
        record_audit_event(
            action=AuditAction.DELETE,
            actor=request.user,
            document_id=doc_id_snapshot,
            document_title=doc_title_snapshot,
            request=request,
        )
        doc.delete()

    try:
        delete_document_bytes(storage_path)
    except Exception:
        pass

    messages.success(request, f'Deleted "{doc_title_snapshot}". Audit history remains preserved.')
    return redirect('document_list')
