from django import forms
from django.contrib.auth.forms import PasswordResetForm, SetPasswordForm, UserCreationForm
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError


class RegistrationForm(UserCreationForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'autocomplete': 'email',
            'placeholder': 'you@company.com',
        }),
    )

    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({
            'autocomplete': 'username',
            'placeholder': 'Choose a username',
            'autofocus': True,
        })
        self.fields['password1'].widget.attrs.update({
            'autocomplete': 'new-password',
            'placeholder': 'Create a strong password',
        })
        self.fields['password2'].widget.attrs.update({
            'autocomplete': 'new-password',
            'placeholder': 'Confirm your password',
        })

    def clean_username(self):
        username = (self.cleaned_data.get('username') or '').strip()
        if User.objects.filter(username__iexact=username).exists():
            raise ValidationError('That username is already taken.')
        return username

    def clean_email(self):
        email = (self.cleaned_data.get('email') or '').strip().lower()
        if User.objects.filter(email__iexact=email).exists():
            raise ValidationError('An account with this email already exists.')
        return email


class PasswordResetRequestForm(PasswordResetForm):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'autocomplete': 'email',
            'placeholder': 'you@company.com',
            'autofocus': True,
        }),
    )

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()

    def get_users(self, email):
        # Allow reset for active users with usable passwords. Case-insensitive match.
        active_users = User._default_manager.filter(email__iexact=email, is_active=True)
        return (u for u in active_users if u.has_usable_password())


class SetPasswordFormStyled(SetPasswordForm):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['new_password1'].widget.attrs.update({
            'autocomplete': 'new-password',
            'placeholder': 'New password',
            'autofocus': True,
        })
        self.fields['new_password2'].widget.attrs.update({
            'autocomplete': 'new-password',
            'placeholder': 'Confirm new password',
        })


class TOTPVerifyForm(forms.Form):
    code = forms.CharField(
        label='Authentication code',
        max_length=32,
        widget=forms.TextInput(attrs={
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'placeholder': '6-digit code or backup code',
            'autofocus': True,
        }),
    )

    def clean_code(self):
        return (self.cleaned_data.get('code') or '').strip()


class TOTPSetupForm(forms.Form):
    code = forms.CharField(
        label='Authenticator code',
        max_length=6,
        min_length=6,
        widget=forms.TextInput(attrs={
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'placeholder': '123456',
            'autofocus': True,
        }),
    )

    def clean_code(self):
        code = ''.join(ch for ch in (self.cleaned_data.get('code') or '') if ch.isdigit())
        if len(code) != 6:
            raise ValidationError('Enter the 6-digit code from your authenticator app.')
        return code


class ResendVerificationForm(forms.Form):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'autocomplete': 'email',
            'placeholder': 'you@company.com',
            'autofocus': True,
        }),
    )

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()


class EmailVerificationCodeForm(forms.Form):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'autocomplete': 'email',
            'placeholder': 'you@company.com',
            'autofocus': True,
        }),
    )
    code = forms.CharField(
        label='Verification code',
        max_length=6,
        min_length=6,
        widget=forms.TextInput(attrs={
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'placeholder': '123456',
        }),
    )

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()

    def clean_code(self):
        code = ''.join(ch for ch in (self.cleaned_data.get('code') or '') if ch.isdigit())
        if len(code) != 6:
            raise ValidationError('Enter the 6-digit verification code from your email.')
        return code


class EmailOTPRequestForm(forms.Form):
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'autocomplete': 'email',
            'placeholder': 'you@company.com',
            'autofocus': True,
        }),
    )

    def clean_email(self):
        return (self.cleaned_data.get('email') or '').strip().lower()


class EmailOTPVerifyForm(forms.Form):
    code = forms.CharField(
        label='Email code',
        max_length=6,
        min_length=6,
        widget=forms.TextInput(attrs={
            'autocomplete': 'one-time-code',
            'inputmode': 'numeric',
            'placeholder': '123456',
            'autofocus': True,
        }),
    )

    def clean_code(self):
        code = ''.join(ch for ch in (self.cleaned_data.get('code') or '') if ch.isdigit())
        if len(code) != 6:
            raise ValidationError('Enter the 6-digit code sent to your email.')
        return code
