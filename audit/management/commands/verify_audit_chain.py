from django.core.management.base import BaseCommand, CommandError
from audit.models import AuditLog


class Command(BaseCommand):
    help = 'Verify the cryptographic hash chain of all AuditLog entries.'

    def handle(self, *args, **options):
        is_valid, count, error = AuditLog.verify_chain()
        if not is_valid:
            raise CommandError(f'Audit chain verification FAILED ({count} checked): {error}')
        self.stdout.write(self.style.SUCCESS(f'Audit chain verified: {count} entries intact.'))
