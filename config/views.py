import logging
import secrets

from django.conf import settings
from django.core.mail import send_mail
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_GET

logger = logging.getLogger(__name__)


def forbidden(request, exception=None):
    return render(request, '403.html', status=403)


def not_found(request, exception=None):
    return render(request, '404.html', status=404)


def server_error(request):
    return render(request, '500.html', status=500)


@require_GET
def email_test(request):
    token = getattr(settings, 'EMAIL_TEST_TOKEN', '')
    supplied = request.GET.get('token', '')
    if not token or not secrets.compare_digest(token.encode(), supplied.encode()):
        return JsonResponse({'detail': 'Not found.'}, status=404)

    to_email = request.GET.get('to')
    if not to_email:
        return JsonResponse({'ok': False, 'error': 'Pass ?to=you@example.com'}, status=400)

    details = {
        'backend': settings.EMAIL_BACKEND,
        'to': to_email,
        'from': settings.DEFAULT_FROM_EMAIL,
        'host': settings.EMAIL_HOST,
        'port': settings.EMAIL_PORT,
        'tls': settings.EMAIL_USE_TLS,
        'ssl': settings.EMAIL_USE_SSL,
    }

    try:
        send_mail(
            subject='TrustVault SMTP test',
            message='This is a TrustVault SMTP test email.',
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[to_email],
            fail_silently=False,
        )
    except Exception as exc:
        logger.exception('SMTP diagnostic failed')
        return JsonResponse(
            {'ok': False, 'error': f'{type(exc).__name__}: {exc}', **details},
            status=500,
        )

    return JsonResponse({'ok': True, **details})
