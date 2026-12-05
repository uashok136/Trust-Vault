from django.contrib import admin
from .models import AuditLog


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = (
        'sequence',
        'timestamp',
        'actor_username',
        'action',
        'document_title_snapshot',
        'target_username',
        'ip_address',
    )
    list_filter = ('action', 'timestamp')
    search_fields = ('actor_username', 'document_title_snapshot', 'target_username', 'document_id_snapshot')
    readonly_fields = [f.name for f in AuditLog._meta.fields]
    ordering = ('-sequence',)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def get_actions(self, request):
        actions = super().get_actions(request)
        actions.pop('delete_selected', None)
        return actions
