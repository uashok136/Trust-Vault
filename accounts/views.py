from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from audit.models import AuditAction
from audit.services import get_client_ip, record_audit_event
from .forms import RegistrationForm

LOGIN_RATE_LIMIT_MAX = 15
LOGIN_RATE_LIMIT_WINDOW = 300  # 5 minutes


def register_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            form.save()
            messages.success(
                request,
                'Your account has been created successfully! Please log in.',
            )
            return redirect('login')
    else:
        form = RegistrationForm()

    return render(request, 'accounts/register.html', {'form': form})


def login_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')

    if request.method == 'POST':
        username = (request.POST.get('username') or '').strip()
        password = request.POST.get('password') or ''
        ip = get_client_ip(request) or 'unknown'
        cache_key = f'login_fail:{ip}:{username.lower()}'
        failures = cache.get(cache_key, 0)

        if failures >= LOGIN_RATE_LIMIT_MAX:
            record_audit_event(
                action=AuditAction.LOGIN_FAILED,
                actor_username=username or 'anonymous',
                metadata={'reason': 'rate_limited'},
                request=request,
            )
            messages.error(request, 'Too many failed login attempts. Please try again in a few minutes.')
            return render(request, 'accounts/login.html', status=429)

        user = authenticate(request, username=username, password=password)
        if user is not None:
            cache.delete(cache_key)
            login(request, user)
            record_audit_event(
                action=AuditAction.LOGIN,
                actor=user,
                request=request,
            )
            next_url = request.POST.get('next') or request.GET.get('next')
            if next_url and url_has_allowed_host_and_scheme(
                next_url,
                allowed_hosts={request.get_host()},
                require_https=request.is_secure(),
            ):
                return redirect(next_url)
            return redirect('document_list')

        cache.set(cache_key, failures + 1, timeout=LOGIN_RATE_LIMIT_WINDOW)
        record_audit_event(
            action=AuditAction.LOGIN_FAILED,
            actor_username=username or 'anonymous',
            metadata={'reason': 'invalid_credentials'},
            request=request,
        )
        messages.error(request, 'Invalid username or password.')

    return render(request, 'accounts/login.html')


@login_required
@require_POST
def logout_view(request):
    record_audit_event(
        action=AuditAction.LOGOUT,
        actor=request.user,
        request=request,
    )
    logout(request)
    messages.success(request, 'You have been logged out successfully.')
    return redirect('login')


@login_required
def dashboard_view(request):
    return redirect('document_list')
