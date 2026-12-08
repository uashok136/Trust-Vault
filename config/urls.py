from django.contrib import admin
from django.db import connection
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import include, path

from . import views as config_views


def root_redirect(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    return redirect('login')


def healthz(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
        return JsonResponse({'status': 'ok'})
    except Exception:
        return JsonResponse({'status': 'db_unavailable'}, status=503)


urlpatterns = [
    path('', root_redirect, name='home'),
    path('healthz/', healthz, name='healthz'),
    path('healthz/email-test/', config_views.email_test, name='email_test'),
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('documents/', include('documents.urls')),
    path('audit/', include('audit.urls')),
]

handler403 = 'config.views.forbidden'
handler404 = 'config.views.not_found'
handler500 = 'config.views.server_error'
