from django.conf import settings
from django.core.mail import send_mail
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = 'Send a test email using the configured EMAIL_* settings (for Gmail SMTP verification).'

    def add_arguments(self, parser):
        parser.add_argument('to_email', help='Recipient email address')

    def handle(self, *args, **options):
        to_email = options['to_email']
        if not settings.EMAIL_HOST_USER or not settings.EMAIL_HOST_PASSWORD:
            raise CommandError('EMAIL_HOST_USER/EMAIL_HOST_PASSWORD are not configured. Set them in .env (Gmail App Password).')
        send_mail(
            subject='TrustVault test email',
            message='This is a test email from TrustVault. Gmail SMTP is configured correctly.',
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[to_email],
            fail_silently=False,
        )
        self.stdout.write(self.style.SUCCESS(f'Test email sent to {to_email} via {settings.EMAIL_HOST}:{settings.EMAIL_PORT}'))
