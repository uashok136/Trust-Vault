import shutil
import tempfile

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings

from documents.models import Document, DocumentShare


class SecurityTestBase(TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._override = override_settings(
            DOCUMENT_STORAGE_BACKEND='local',
            DOCUMENT_LOCAL_ROOT=self.tmp,
        )
        self._override.enable()
        self.addCleanup(self._override.disable)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_user(self, username, password='Strong-Pass-123'):
        return User.objects.create_user(username=username, password=password)

    def make_admin(self, username='admin'):
        user = self.make_user(username)
        user.is_staff = True
        user.is_superuser = True
        user.save()
        return user

    def make_doc(
        self,
        owner,
        name='secret.pdf',
        data=b'%PDF-1.4\n%%EOF',
        content_type='application/pdf',
    ):
        self.client.force_login(owner)
        upload = SimpleUploadedFile(name, data, content_type=content_type)
        response = self.client.post('/documents/upload/', {'title': name, 'file': upload})
        self.assertEqual(response.status_code, 302, 'upload failed')
        return Document.objects.get(original_filename=name)

    def share(self, owner, doc, user, permission='VIEW'):
        return DocumentShare.objects.create(
            document=doc,
            shared_with=user,
            permission=permission,
            granted_by=owner,
        )
