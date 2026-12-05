import uuid

from django.contrib.auth.decorators import login_required
from django.db.models import Q
from django.shortcuts import render
from django.views.decorators.http import require_GET

from documents.models import Document
from documents.permissions import can_manage_document, is_admin
from .models import AuditAction, AuditLog


@login_required
@require_GET
def audit_log_list_view(request):
    doc_filter = request.GET.get('document', '').strip()
    action_filter = request.GET.get('action', '').strip()

    if is_admin(request.user):
        logs = AuditLog.objects.all()
    else:
        owned_doc_ids = list(Document.objects.filter(owner=request.user).values_list('id', flat=True))
        uploaded_doc_ids = list(
            AuditLog.objects.filter(
                actor_user_id_snapshot=request.user.id,
                action=AuditAction.UPLOAD,
                document_id_snapshot__isnull=False,
            ).values_list('document_id_snapshot', flat=True)
        )
        all_owner_doc_ids = set(owned_doc_ids) | set(uploaded_doc_ids)
        logs = AuditLog.objects.filter(
            Q(document_id_snapshot__in=all_owner_doc_ids)
            | Q(actor_user_id_snapshot=request.user.id, document_id_snapshot__isnull=True)
        )

    selected_document = None
    if doc_filter:
        try:
            doc_uuid = uuid.UUID(doc_filter)
        except ValueError:
            return render(request, '403.html', status=403)

        selected_document = Document.objects.filter(pk=doc_uuid).first()
        if selected_document is not None:
            if not can_manage_document(request.user, selected_document):
                return render(request, '403.html', status=403)
        elif not is_admin(request.user):
            was_owner = AuditLog.objects.filter(
                document_id_snapshot=doc_uuid,
                actor_user_id_snapshot=request.user.id,
                action__in=[AuditAction.UPLOAD, AuditAction.DELETE],
            ).exists()
            if not was_owner:
                return render(request, '403.html', status=403)

        logs = logs.filter(document_id_snapshot=doc_uuid)

    if action_filter and action_filter in AuditAction.values:
        logs = logs.filter(action=action_filter)

    chain_valid, chain_count, chain_error = AuditLog.verify_chain()

    return render(
        request,
        'audit/list.html',
        {
            'logs': logs[:200],
            'actions': AuditAction.choices,
            'action_filter': action_filter,
            'doc_filter': doc_filter,
            'selected_document': selected_document,
            'chain_valid': chain_valid,
            'chain_count': chain_count,
            'chain_error': chain_error,
        },
    )
