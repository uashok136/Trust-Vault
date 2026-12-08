from django.db import migrations


def grandfather_verified(apps, schema_editor):
    User = apps.get_model('auth', 'User')
    Profile = apps.get_model('accounts', 'UserSecurityProfile')
    from django.utils import timezone
    now = timezone.now()
    for user in User.objects.all():
        profile, _ = Profile.objects.get_or_create(user_id=user.id)
        if not profile.email_verified:
            profile.email_verified = True
            profile.email_verified_at = now
            profile.save(update_fields=['email_verified', 'email_verified_at', 'updated_at'])


def noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ('accounts', '0002_add_email_verified_at'),
    ]

    operations = [
        migrations.RunPython(grandfather_verified, noop),
    ]
