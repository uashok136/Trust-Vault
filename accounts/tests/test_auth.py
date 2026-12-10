import re

from django.contrib.auth.models import User
from django.core import mail
from django.core.cache import cache
from django.test import Client, TestCase, override_settings

from accounts.models import UserSecurityProfile
from audit.models import AuditAction, AuditLog


class AuthTest(TestCase):
    def setUp(self):
        cache.clear()

    def test_password_is_hashed_and_login_works(self):
        User.objects.create_user('alice', password='Strong-Pass-123')
        user = User.objects.get(username='alice')
        self.assertNotEqual(user.password, 'Strong-Pass-123')
        self.assertTrue(user.check_password('Strong-Pass-123'))

        response = self.client.post(
            '/accounts/login/', {'username': 'alice', 'password': 'Strong-Pass-123'}
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(AuditLog.objects.filter(action=AuditAction.LOGIN).exists())

    def test_failed_login_is_audited_and_message_is_generic(self):
        User.objects.create_user('alice', password='Strong-Pass-123')
        response = self.client.post(
            '/accounts/login/', {'username': 'alice', 'password': 'wrong'}
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Invalid username/email or password')
        self.assertTrue(
            AuditLog.objects.filter(action=AuditAction.LOGIN_FAILED).exists()
        )

    def test_login_rate_limit(self):
        User.objects.create_user('alice', password='Strong-Pass-123')
        for _ in range(15):
            self.client.post(
                '/accounts/login/', {'username': 'alice', 'password': 'wrong'}
            )
        response = self.client.post(
            '/accounts/login/', {'username': 'alice', 'password': 'wrong'}
        )
        self.assertEqual(response.status_code, 429)

    def test_session_cookie_is_hardened(self):
        User.objects.create_user('alice', password='Strong-Pass-123')
        response = self.client.post(
            '/accounts/login/', {'username': 'alice', 'password': 'Strong-Pass-123'}
        )
        cookie = response.cookies.get('sessionid')
        self.assertIsNotNone(cookie)
        self.assertTrue(cookie['httponly'])

    def test_post_without_csrf_is_rejected(self):
        user = User.objects.create_user('alice', password='Strong-Pass-123')
        client = Client(enforce_csrf_checks=True)
        client.force_login(user)
        response = client.post('/documents/upload/', {'title': 'x'})
        self.assertEqual(response.status_code, 403)

    def test_healthz_reports_ok(self):
        response = self.client.get('/healthz/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok'})

    def test_registration_rejects_duplicate_username_case_insensitively(self):
        User.objects.create_user('Alice', password='Strong-Pass-123')
        response = self.client.post('/accounts/register/', {
            'username': 'alice',
            'email': 'new@example.com',
            'password1': 'Another-Strong-123',
            'password2': 'Another-Strong-123',
        })
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'already taken')

    @override_settings(REQUIRE_EMAIL_VERIFICATION=True)
    def test_registration_email_contains_code_and_otp_verifies_account(self):
        response = self.client.post('/accounts/register/', {
            'username': 'bob',
            'email': 'bob@example.com',
            'password1': 'Another-Strong-123',
            'password2': 'Another-Strong-123',
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertIn('verify-email', body)
        match = re.search(r'\b(\d{6})\b', body)
        self.assertIsNotNone(match)

        user = User.objects.get(username='bob')
        self.assertFalse(user.is_active)
        self.assertFalse(UserSecurityProfile.objects.get(user=user).email_verified)

        response = self.client.post('/accounts/verify-email/code/', {
            'email': 'bob@example.com',
            'code': match.group(1),
        })
        self.assertEqual(response.status_code, 302)
        user.refresh_from_db()
        self.assertTrue(user.is_active)
        self.assertTrue(UserSecurityProfile.objects.get(user=user).email_verified)
