from django.conf import settings
from django.db import models
from django.utils import timezone


class UserSecurityProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name='security_profile')
    email_verified = models.BooleanField(default=False)
    email_verified_at = models.DateTimeField(null=True, blank=True)
    totp_secret = models.CharField(max_length=64, blank=True, default='')
    totp_enabled = models.BooleanField(default=False)
    totp_confirmed_at = models.DateTimeField(null=True, blank=True)
    backup_codes_hash = models.JSONField(default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def mark_email_verified(self):
        if not self.email_verified:
            self.email_verified = True
            self.email_verified_at = timezone.now()
            self.save(update_fields=['email_verified', 'email_verified_at', 'updated_at'])

    def __str__(self):
        return f'SecurityProfile({self.user_id})'
