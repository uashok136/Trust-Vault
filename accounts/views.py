import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, get_user_model, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import (
    PasswordResetCompleteView as DjangoPasswordResetCompleteView,
    PasswordResetConfirmView as DjangoPasswordResetConfirmView,
    PasswordResetDoneView as DjangoPasswordResetDoneView,
    PasswordResetView as DjangoPasswordResetView,
)
from django.core.cache import cache
from django.core.mail import send_mail
from django.shortcuts import redirect, render
from django.template.loader import render_to_string
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import url_has_allowed_host_and_scheme, urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.http import require_POST

from audit.models import AuditAction
from audit.services import get_client_ip, record_audit_event
from .forms import (
    EmailOTPRequestForm,
    EmailOTPVerifyForm,
    EmailVerificationCodeForm,
    PasswordResetRequestForm,
    RegistrationForm,
    ResendVerificationForm,
    SetPasswordFormStyled,
    TOTPSetupForm,
    TOTPVerifyForm,
)
from .models import UserSecurityProfile
from .security import (
    build_otpauth_uri,
    generate_backup_codes,
    generate_totp_secret,
    hash_backup_codes,
    verify_backup_code,
    verify_totp,
)
from .tokens import email_verification_token
from .email_otp import invalidate_email_otp, issue_email_otp, verify_email_otp

logger = logging.getLogger(__name__)

LOGIN_RATE_LIMIT_MAX = 15
LOGIN_RATE_LIMIT_WINDOW = 300  # 5 minutes
MFA_SESSION_KEY = 'pending_mfa_user_id'
MFA_SESSION_BACKEND_KEY = 'pending_mfa_backend'
MFA_SESSION_TS_KEY = 'pending_mfa_ts'
MFA_SESSION_MAX_AGE = 300
MFA_VERIFY_MAX = 10
MFA_VERIFY_WINDOW = 300
EMAIL_OTP_SESSION_EMAIL = 'email_otp_email'
EMAIL_OTP_SESSION_TS = 'email_otp_ts'
EMAIL_OTP_MAX_AGE = 600
EMAIL_VERIFICATION_SESSION_EMAIL = 'email_verification_email'


def _get_security_profile(user):
    profile, _ = UserSecurityProfile.objects.get_or_create(user=user)
    return profile


def _mfa_required_for_user(user):
    profile = _get_security_profile(user)
    return bool(profile.totp_enabled and profile.totp_secret)


def _set_pending_mfa(request, user):
    request.session[MFA_SESSION_KEY] = user.pk
    request.session[MFA_SESSION_BACKEND_KEY] = user.backend
    request.session[MFA_SESSION_TS_KEY] = int(timezone.now().timestamp())
    request.session.modified = True


def _clear_pending_mfa(request):
    for k in (MFA_SESSION_KEY, MFA_SESSION_BACKEND_KEY, MFA_SESSION_TS_KEY):
        request.session.pop(k, None)
    request.session.modified = True


def _get_pending_mfa_user(request):
    uid = request.session.get(MFA_SESSION_KEY)
    ts = request.session.get(MFA_SESSION_TS_KEY)
    backend = request.session.get(MFA_SESSION_BACKEND_KEY)
    if not uid or not ts or not backend:
        return None
    if (int(timezone.now().timestamp()) - int(ts)) > MFA_SESSION_MAX_AGE:
        _clear_pending_mfa(request)
        return None
    User = get_user_model()
    try:
        user = User.objects.get(pk=uid, is_active=True)
    except User.DoesNotExist:
        _clear_pending_mfa(request)
        return None
    user.backend = backend
    return user


def _send_verification_email(request, user):
    profile = _get_security_profile(user)
    if profile.email_verified:
        return False
    uid = urlsafe_base64_encode(force_bytes(user.pk))
    token = email_verification_token.make_token(user)
    verify_path = reverse_lazy('verify_email_confirm', kwargs={'uidb64': uid, 'token': token})
    verify_url = request.build_absolute_uri(str(verify_path))
    code_entry_url = request.build_absolute_uri(str(reverse_lazy('verify_email_code')))
    expiry_seconds = int(getattr(settings, 'EMAIL_VERIFICATION_TIMEOUT', 60 * 60 * 24))
    code = issue_email_otp(user.email, purpose='verify_email', ttl=expiry_seconds)
    subject = render_to_string('accounts/verify_email_subject.txt', {'user': user}).strip()
    body = render_to_string('accounts/verify_email_email.txt', {
        'user': user,
        'verify_url': verify_url,
        'code_entry_url': code_entry_url,
        'code': code,
        'expiry_hours': expiry_seconds // 3600,
    })
    send_mail(subject, body, getattr(settings, 'DEFAULT_FROM_EMAIL', None), [user.email], fail_silently=False)
    request.session[EMAIL_VERIFICATION_SESSION_EMAIL] = user.email
    request.session.modified = True
    record_audit_event(
        action=AuditAction.PASSWORD_RESET_REQUEST,
        actor=user,
        metadata={'event': 'email_verification_sent', 'email': user.email},
        request=request,
    )
    return True


def register_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save(commit=False)
            user.email = (form.cleaned_data.get('email') or '').strip().lower()
            require_verification = getattr(settings, 'REQUIRE_EMAIL_VERIFICATION', True)
            if require_verification:
                user.is_active = False
            user.save()
            _get_security_profile(user)
            if require_verification:
                try:
                    _send_verification_email(request, user)
                except Exception:
                    logger.exception('Failed to send verification email for user %s', user.pk)
                    messages.warning(request, 'Account created, but we could not send the verification email. Please use "Resend verification email".')
                    return redirect('resend_verification')
                messages.success(request, 'Account created. Check your email to verify your address before signing in.')
                return redirect('verify_email_sent')
            messages.success(request, 'Your account has been created successfully! Please log in.')
            return redirect('login')
    else:
        form = RegistrationForm()

    return render(request, 'accounts/register.html', {'form': form})


def verify_email_sent_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    return render(request, 'accounts/verify_email_sent.html')


def verify_email_code_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')

    initial_email = (request.session.get(EMAIL_VERIFICATION_SESSION_EMAIL) or '').strip().lower()
    if request.method == 'POST':
        form = EmailVerificationCodeForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            code = form.cleaned_data['code']
            if verify_email_otp(email, code, purpose='verify_email'):
                User = get_user_model()
                user = User.objects.filter(email__iexact=email).order_by('id').first()
                if user is None:
                    form.add_error('code', 'Invalid or expired code.')
                else:
                    profile = _get_security_profile(user)
                    if not profile.email_verified:
                        profile.email_verified = True
                        profile.email_verified_at = timezone.now()
                        profile.save(update_fields=['email_verified', 'email_verified_at', 'updated_at'])
                    if not user.is_active:
                        user.is_active = True
                        user.save(update_fields=['is_active'])
                    request.session.pop(EMAIL_VERIFICATION_SESSION_EMAIL, None)
                    request.session.modified = True
                    record_audit_event(
                        action=AuditAction.LOGIN,
                        actor=user,
                        metadata={'event': 'email_verified', 'method': 'email_otp'},
                        request=request,
                    )
                    messages.success(request, 'Your email has been verified. You can now sign in.')
                    return redirect('login')
            else:
                form.add_error('code', 'Invalid or expired code. Request a new code if needed.')
    else:
        form = EmailVerificationCodeForm(initial={'email': initial_email})

    return render(request, 'accounts/verify_email_code.html', {'form': form})


def resend_verification_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    if request.method == 'POST':
        form = ResendVerificationForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            User = get_user_model()
            user = User.objects.filter(email__iexact=email).order_by('id').first()
            # Always show same response to avoid account enumeration.
            if user and not user.is_active:
                profile = _get_security_profile(user)
                if not profile.email_verified:
                    try:
                        _send_verification_email(request, user)
                    except Exception:
                        logger.exception('Failed to resend verification email for user %s', user.pk)
            messages.success(request, 'If an account with that email needs verification, a verification email has been sent.')
            return redirect('verify_email_sent')
    else:
        form = ResendVerificationForm()
    return render(request, 'accounts/resend_verification.html', {'form': form})


def verify_email_confirm_view(request, uidb64, token):
    if request.user.is_authenticated:
        return redirect('document_list')
    User = get_user_model()
    user = None
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = User.objects.get(pk=uid)
    except Exception:
        user = None

    valid = user is not None and email_verification_token.check_token(user, token)
    if not valid:
        return render(request, 'accounts/verify_email_confirm.html', {'validlink': False}, status=400)

    profile = _get_security_profile(user)
    if not profile.email_verified:
        profile.email_verified = True
        profile.email_verified_at = timezone.now()
        profile.save(update_fields=['email_verified', 'email_verified_at', 'updated_at'])
    if not user.is_active:
        user.is_active = True
        user.save(update_fields=['is_active'])
    invalidate_email_otp(user.email, purpose='verify_email')
    request.session.pop(EMAIL_VERIFICATION_SESSION_EMAIL, None)
    request.session.modified = True
    record_audit_event(
        action=AuditAction.LOGIN,
        actor=user,
        metadata={'event': 'email_verified', 'method': 'link'},
        request=request,
    )
    return render(request, 'accounts/verify_email_confirm.html', {'validlink': True, 'verified_user': user})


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
        matched = None
        if user is None and username:
            User = get_user_model()
            lookup = {'email__iexact': username} if '@' in username else {'username__iexact': username}
            matched = User.objects.filter(**lookup).order_by('id').first()
            if matched and matched.username != username:
                user = authenticate(request, username=matched.get_username(), password=password)

        # Handle unverified/inactive account with correct password.
        candidate = user
        if candidate is None and matched and matched.check_password(password):
            candidate = matched
        if candidate is not None and not candidate.is_active:
            profile = _get_security_profile(candidate)
            if not profile.email_verified and getattr(settings, 'REQUIRE_EMAIL_VERIFICATION', True):
                messages.error(request, 'Please verify your email address before signing in. You can resend the verification email.')
                return render(request, 'accounts/login.html', {'show_resend_verification': True, 'prefill_email': candidate.email})

        if user is not None and user.is_active:
            cache.delete(cache_key)
            if _mfa_required_for_user(user):
                _set_pending_mfa(request, user)
                next_url = request.POST.get('next') or request.GET.get('next')
                if next_url and url_has_allowed_host_and_scheme(
                    next_url,
                    allowed_hosts={request.get_host()},
                    require_https=request.is_secure(),
                ):
                    request.session['mfa_next'] = next_url
                    request.session.modified = True
                return redirect('mfa_verify')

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
        messages.error(request, 'Invalid username/email or password.')

    return render(request, 'accounts/login.html')


def email_otp_request_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    if request.method == 'POST':
        form = EmailOTPRequestForm(request.POST)
        if form.is_valid():
            email = form.cleaned_data['email']
            ip = get_client_ip(request) or 'unknown'
            rl_key = f'emailotp_req:{ip}:{email}'
            if cache.get(rl_key, 0) >= 5:
                messages.error(request, 'Too many code requests. Please wait a few minutes and try again.')
                return render(request, 'accounts/email_otp_request.html', {'form': form}, status=429)
            cache.set(rl_key, cache.get(rl_key, 0) + 1, timeout=600)

            User = get_user_model()
            user = User.objects.filter(email__iexact=email, is_active=True).order_by('id').first()
            if user:
                profile = _get_security_profile(user)
                if profile.email_verified or not getattr(settings, 'REQUIRE_EMAIL_VERIFICATION', True):
                    code = issue_email_otp(email, purpose='login', ttl=600)
                    try:
                        send_mail(
                            'Your TrustVault sign-in code',
                            f'Your TrustVault sign-in code is: {code}\n\nThis code expires in 10 minutes. If you did not request it, ignore this email.',
                            getattr(settings, 'DEFAULT_FROM_EMAIL', None),
                            [email],
                            fail_silently=False,
                        )
                    except Exception:
                        logger.exception('Failed to send email sign-in code to %s', email)
            request.session[EMAIL_OTP_SESSION_EMAIL] = email
            request.session[EMAIL_OTP_SESSION_TS] = int(timezone.now().timestamp())
            request.session.modified = True
            messages.success(request, 'If an eligible account exists for that email, a sign-in code has been sent.')
            return redirect('email_otp_verify')
    else:
        form = EmailOTPRequestForm()
    return render(request, 'accounts/email_otp_request.html', {'form': form})


def email_otp_verify_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    email = request.session.get(EMAIL_OTP_SESSION_EMAIL)
    ts = request.session.get(EMAIL_OTP_SESSION_TS)
    if not email or not ts or (int(timezone.now().timestamp()) - int(ts)) > EMAIL_OTP_MAX_AGE:
        messages.error(request, 'Email code session expired. Please request a new code.')
        return redirect('email_otp_request')

    if request.method == 'POST':
        form = EmailOTPVerifyForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data['code']
            if verify_email_otp(email, code, purpose='login'):
                User = get_user_model()
                user = User.objects.filter(email__iexact=email, is_active=True).order_by('id').first()
                if not user:
                    form.add_error('code', 'Invalid or expired code.')
                else:
                    profile = _get_security_profile(user)
                    if getattr(settings, 'REQUIRE_EMAIL_VERIFICATION', True) and not profile.email_verified:
                        form.add_error('code', 'Email is not verified for this account.')
                    else:
                        user.backend = 'django.contrib.auth.backends.ModelBackend'
                        if _mfa_required_for_user(user):
                            _set_pending_mfa(request, user)
                            for k in (EMAIL_OTP_SESSION_EMAIL, EMAIL_OTP_SESSION_TS):
                                request.session.pop(k, None)
                            request.session.modified = True
                            return redirect('mfa_verify')
                        login(request, user)
                        for k in (EMAIL_OTP_SESSION_EMAIL, EMAIL_OTP_SESSION_TS):
                            request.session.pop(k, None)
                        request.session.modified = True
                        record_audit_event(action=AuditAction.LOGIN, actor=user, metadata={'method': 'email_otp'}, request=request)
                        return redirect('document_list')
            else:
                form.add_error('code', 'Invalid or expired code.')
    else:
        form = EmailOTPVerifyForm()
    return render(request, 'accounts/email_otp_verify.html', {'form': form, 'email': email})


def mfa_verify_view(request):
    if request.user.is_authenticated:
        return redirect('document_list')
    pending_user = _get_pending_mfa_user(request)
    if not pending_user:
        messages.error(request, 'Your sign-in session expired. Please sign in again.')
        return redirect('login')

    profile = _get_security_profile(pending_user)
    if not (profile.totp_enabled and profile.totp_secret):
        _clear_pending_mfa(request)
        login(request, pending_user)
        return redirect('document_list')

    ip = get_client_ip(request) or 'unknown'
    throttle_key = f'mfa_fail:{ip}:{pending_user.pk}'
    failures = cache.get(throttle_key, 0)
    if failures >= MFA_VERIFY_MAX:
        messages.error(request, 'Too many invalid codes. Please sign in again later.')
        return render(request, 'accounts/mfa_verify.html', {'form': TOTPVerifyForm()}, status=429)

    if request.method == 'POST':
        form = TOTPVerifyForm(request.POST)
        if form.is_valid():
            code = form.cleaned_data['code']
            ok = verify_totp(profile.totp_secret, code)
            used_backup = False
            remaining = profile.backup_codes_hash or []
            if not ok:
                ok, remaining = verify_backup_code(profile.backup_codes_hash or [], code)
                used_backup = ok
            if ok:
                cache.delete(throttle_key)
                if used_backup:
                    profile.backup_codes_hash = remaining
                    profile.save(update_fields=['backup_codes_hash', 'updated_at'])
                login(request, pending_user)
                _clear_pending_mfa(request)
                record_audit_event(
                    action=AuditAction.LOGIN,
                    actor=pending_user,
                    metadata={'mfa': True, 'backup_code': used_backup},
                    request=request,
                )
                next_url = request.session.pop('mfa_next', None)
                request.session.modified = True
                if next_url and url_has_allowed_host_and_scheme(
                    next_url,
                    allowed_hosts={request.get_host()},
                    require_https=request.is_secure(),
                ):
                    return redirect(next_url)
                return redirect('document_list')

            cache.set(throttle_key, failures + 1, timeout=MFA_VERIFY_WINDOW)
            record_audit_event(
                action=AuditAction.LOGIN_FAILED,
                actor=pending_user,
                metadata={'reason': 'invalid_mfa_code'},
                request=request,
            )
            form.add_error('code', 'Invalid authentication code.')
    else:
        form = TOTPVerifyForm()
    return render(request, 'accounts/mfa_verify.html', {'form': form})


@login_required
def mfa_setup_view(request):
    profile = _get_security_profile(request.user)
    if request.method == 'POST':
        if request.POST.get('action') == 'disable':
            if not profile.totp_enabled:
                messages.info(request, 'Two-factor authentication is already disabled.')
                return redirect('mfa_setup')
            profile.totp_enabled = False
            profile.totp_secret = ''
            profile.backup_codes_hash = []
            profile.totp_confirmed_at = None
            profile.save(update_fields=['totp_enabled', 'totp_secret', 'backup_codes_hash', 'totp_confirmed_at', 'updated_at'])
            record_audit_event(action=AuditAction.LOGOUT, actor=request.user, metadata={'event': 'mfa_disabled'}, request=request)
            messages.success(request, 'Two-factor authentication disabled.')
            return redirect('mfa_setup')

        form = TOTPSetupForm(request.POST)
        secret = request.session.get('mfa_setup_secret') or profile.totp_secret
        if form.is_valid() and secret:
            if verify_totp(secret, form.cleaned_data['code']):
                backup_codes = generate_backup_codes()
                profile.totp_secret = secret
                profile.totp_enabled = True
                profile.totp_confirmed_at = timezone.now()
                profile.backup_codes_hash = hash_backup_codes(backup_codes)
                profile.save(update_fields=['totp_secret', 'totp_enabled', 'totp_confirmed_at', 'backup_codes_hash', 'updated_at'])
                request.session.pop('mfa_setup_secret', None)
                request.session['mfa_backup_codes_once'] = backup_codes
                request.session.modified = True
                record_audit_event(action=AuditAction.LOGIN, actor=request.user, metadata={'event': 'mfa_enabled'}, request=request)
                messages.success(request, 'Two-factor authentication enabled. Save your backup codes now.')
                return redirect('mfa_setup')
            form.add_error('code', 'Invalid code. Make sure your authenticator time is correct and try again.')
    else:
        form = TOTPSetupForm()
        if not profile.totp_enabled:
            secret = generate_totp_secret()
            request.session['mfa_setup_secret'] = secret
            request.session.modified = True
        else:
            secret = profile.totp_secret

    if not profile.totp_enabled:
        secret = request.session.get('mfa_setup_secret') or secret
    else:
        secret = profile.totp_secret

    backup_codes_once = request.session.pop('mfa_backup_codes_once', None)
    if backup_codes_once is not None:
        request.session.modified = True

    otpauth_uri = build_otpauth_uri(request.user, secret) if secret and not profile.totp_enabled else ''

    return render(request, 'accounts/mfa_setup.html', {
        'form': form,
        'profile': profile,
        'secret': secret if not profile.totp_enabled else '',
        'otpauth_uri': otpauth_uri,
        'qr_data_url': '',
        'backup_codes_once': backup_codes_once,
    })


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


class PasswordResetRequestView(DjangoPasswordResetView):
    template_name = 'accounts/password_reset.html'
    email_template_name = 'accounts/password_reset_email.txt'
    subject_template_name = 'accounts/password_reset_subject.txt'
    success_url = reverse_lazy('password_reset_done')
    form_class = PasswordResetRequestForm

    def form_valid(self, form):
        email = (form.cleaned_data.get('email') or '').strip().lower()
        response = super().form_valid(form)
        record_audit_event(
            action=AuditAction.PASSWORD_RESET_REQUEST,
            actor_username=f'password-reset:{email[:120]}' if email else 'password-reset:unknown',
            metadata={'email': email},
            request=self.request,
        )
        return response


class PasswordResetDoneView(DjangoPasswordResetDoneView):
    template_name = 'accounts/password_reset_done.html'


class PasswordResetConfirmView(DjangoPasswordResetConfirmView):
    template_name = 'accounts/password_reset_confirm.html'
    success_url = reverse_lazy('password_reset_complete')
    form_class = SetPasswordFormStyled

    def form_valid(self, form):
        response = super().form_valid(form)
        user = self.user
        # Invalidate existing sessions after password reset.
        try:
            from django.contrib.sessions.models import Session
            from django.utils import timezone as dj_tz
            for s in Session.objects.filter(expire_date__gte=dj_tz.now()):
                data = s.get_decoded()
                if str(data.get('_auth_user_id')) == str(user.pk):
                    s.delete()
        except Exception:
            pass
        # If user had 2FA, keep it enabled (good). Mark email verified since they proved mailbox control.
        try:
            profile, _ = UserSecurityProfile.objects.get_or_create(user=user)
            if not profile.email_verified and user.email:
                profile.email_verified = True
                profile.email_verified_at = timezone.now()
                profile.save(update_fields=['email_verified', 'email_verified_at', 'updated_at'])
        except Exception:
            pass
        record_audit_event(
            action=AuditAction.PASSWORD_RESET_COMPLETE,
            actor=user,
            metadata={'event': 'password_reset_completed'},
            request=self.request,
        )
        return response


class PasswordResetCompleteView(DjangoPasswordResetCompleteView):
    template_name = 'accounts/password_reset_complete.html'
