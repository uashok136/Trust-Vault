from django.contrib import admin

from .models import Document, DocumentShare


class ReadOnlyAdmin(admin.ModelAdmin):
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


@admin.register(Document)
class DocumentAdmin(ReadOnlyAdmin):
    list_display = ('title', 'owner', 'content_type', 'file_size', 'uploaded_at')
    search_fields = ('title', 'original_filename', 'owner__username')
    list_filter = ('content_type', 'uploaded_at')
    readonly_fields = [field.name for field in Document._meta.fields]


@admin.register(DocumentShare)
class DocumentShareAdmin(ReadOnlyAdmin):
    list_display = ('document', 'shared_with', 'permission', 'granted_by', 'updated_at')
    list_filter = ('permission', 'updated_at')
    search_fields = ('document__title', 'shared_with__username', 'granted_by__username')
    readonly_fields = [field.name for field in DocumentShare._meta.fields]
