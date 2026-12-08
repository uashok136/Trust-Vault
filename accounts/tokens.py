from django.contrib.auth.tokens import PasswordResetTokenGenerator


class EmailVerificationTokenGenerator(PasswordResetTokenGenerator):
    def _make_hash_value(self, user, timestamp):
        # Include email and verification state so token is invalid after verification/email change.
        profile = getattr(user, 'security_profile', None)
        verified = '1' if (profile and profile.email_verified) else '0'
        email = (user.email or '').lower()
        return f'{user.pk}{timestamp}{user.is_active}{email}{verified}'


email_verification_token = EmailVerificationTokenGenerator()
