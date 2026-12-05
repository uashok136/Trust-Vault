from django.test import RequestFactory, TestCase, override_settings

from audit.services import get_client_ip


class ClientIpTest(TestCase):
    def setUp(self):
        self.factory = RequestFactory()

    @override_settings(TRUST_PROXY_HEADERS=False)
    def test_ignores_forwarded_header_when_proxy_not_trusted(self):
        request = self.factory.get(
            '/',
            REMOTE_ADDR='192.0.2.10',
            HTTP_X_FORWARDED_FOR='198.51.100.7',
        )
        self.assertEqual(get_client_ip(request), '192.0.2.10')

    @override_settings(TRUST_PROXY_HEADERS=True)
    def test_uses_rightmost_forwarded_hop_when_trusted(self):
        request = self.factory.get(
            '/',
            REMOTE_ADDR='10.0.0.1',
            HTTP_X_FORWARDED_FOR='203.0.113.5, 10.0.0.9',
        )
        self.assertEqual(get_client_ip(request), '10.0.0.9')

    @override_settings(TRUST_PROXY_HEADERS=True, TRUSTED_PROXY_COUNT=2)
    def test_uses_configured_trusted_proxy_count(self):
        request = self.factory.get(
            '/',
            REMOTE_ADDR='10.0.0.1',
            HTTP_X_FORWARDED_FOR='203.0.113.5, 10.0.0.9',
        )
        self.assertEqual(get_client_ip(request), '203.0.113.5')

    @override_settings(TRUST_PROXY_HEADERS=True)
    def test_invalid_forwarded_value_falls_back_to_remote_addr(self):
        request = self.factory.get(
            '/',
            REMOTE_ADDR='192.0.2.10',
            HTTP_X_FORWARDED_FOR='not-an-ip',
        )
        self.assertEqual(get_client_ip(request), '192.0.2.10')

    @override_settings(TRUST_PROXY_HEADERS=True)
    def test_invalid_remote_addr_returns_none(self):
        request = self.factory.get('/', REMOTE_ADDR='garbage')
        self.assertIsNone(get_client_ip(request))
