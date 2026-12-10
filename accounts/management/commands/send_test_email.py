from django.conf import settings
from django.core.mail import send_mail
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Send a test email through the configured Brevo API backend.'

    def add_arguments(self, parser):
        parser.add_argument('to_email', help='Recipient email address')

    def handle(self, *args, **options):
        if not getattr(settings, 'BREVO_API_KEY', ''):
            raise CommandError('BREVO_API_KEY is not configured. Add it to .env.')

        to_email = options['to_email']
        send_mail(
            subject='TrustVault test email',
            message='This is a test email from TrustVault. The Brevo API is configured correctly.',
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[to_email],
            fail_silently=False,
        )
        self.stdout.write(self.style.SUCCESS(f'Test email sent to {to_email} via the Brevo API.'))
