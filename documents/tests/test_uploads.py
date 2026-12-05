from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings

from documents.models import Document
from documents.tests.base import SecurityTestBase
from documents.validators import sanitize_filename


class UploadValidationTest(SecurityTestBase):
    def _upload(self, name, data, content_type):
        owner = self.make_user('alice')
        self.client.force_login(owner)
        upload = SimpleUploadedFile(name, data, content_type=content_type)
        return self.client.post('/documents/upload/', {'title': name, 'file': upload})

    def test_rejects_disallowed_extension(self):
        response = self._upload('evil.html', b'<script>alert(1)</script>', 'text/html')
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Document.objects.filter(title='evil.html').exists())

    def test_rejects_bad_magic_bytes(self):
        response = self._upload('fake.pdf', b'this is not a pdf', 'application/pdf')
        self.assertEqual(response.status_code, 400)

    def test_rejects_empty_file(self):
        response = self._upload('empty.pdf', b'', 'application/pdf')
        self.assertEqual(response.status_code, 400)

    @override_settings(MAX_UPLOAD_SIZE_BYTES=10)
    def test_rejects_oversized_file(self):
        response = self._upload('big.pdf', b'%PDF-1.4' + b'x' * 40, 'application/pdf')
        self.assertEqual(response.status_code, 400)

    def test_accepts_valid_pdf(self):
        response = self._upload('ok.pdf', b'%PDF-1.4\n%%EOF', 'application/pdf')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Document.objects.filter(original_filename='ok.pdf').exists())

    def test_filename_sanitization_prevents_path_and_header_injection(self):
        self.assertEqual(sanitize_filename('../../etc/passwd'), 'passwd')

        cleaned = sanitize_filename('a\r\nSet-Cookie: x')
        self.assertNotIn('\r', cleaned)
        self.assertNotIn('\n', cleaned)

        self.assertNotIn('"', sanitize_filename('a"b.pdf'))
        self.assertNotIn('\\', sanitize_filename('a\\b.pdf'))
