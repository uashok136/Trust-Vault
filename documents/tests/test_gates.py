import uuid

from django.contrib import admin
from django.db import connection, transaction
from django.test import TestCase

from audit.models import AuditAction, AuditLog
from documents.models import Document, DocumentShare
from documents.tests.base import SecurityTestBase


class AdminReadOnlyTest(TestCase):
    def test_document_and_share_admin_are_read_only(self):
        for model in (Document, DocumentShare):
            model_admin = admin.site._registry[model]
            self.assertFalse(model_admin.has_add_permission(None))
            self.assertFalse(model_admin.has_change_permission(None))
            self.assertFalse(model_admin.has_delete_permission(None))


class G1AuthorizationTest(SecurityTestBase):
    def test_private_document_is_unreachable_by_other_user(self):
        owner = self.make_user('alice')
        attacker = self.make_user('bob')
        doc = self.make_doc(owner)

        self.client.force_login(attacker)
        urls = [
            f'/documents/{doc.id}/',
            f'/documents/{doc.id}/view/',
            f'/documents/{doc.id}/download/',
        ]
        for url in urls:
            self.assertEqual(self.client.get(url).status_code, 404, url)

    def test_guessed_uuid_is_refused(self):
        attacker = self.make_user('bob')
        self.client.force_login(attacker)
        self.assertEqual(
            self.client.get(f'/documents/{uuid.uuid4()}/').status_code, 404
        )

    def test_anonymous_user_never_gets_file_bytes(self):
        owner = self.make_user('alice')
        doc = self.make_doc(owner)
        self.client.logout()
        for url in (f'/documents/{doc.id}/view/', f'/documents/{doc.id}/download/'):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302)

    def test_owner_sees_private_document(self):
        owner = self.make_user('alice')
        doc = self.make_doc(owner)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/').status_code, 200)


class G2RevocationTest(SecurityTestBase):
    def test_revoke_blocks_all_paths_immediately(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)
        self.share(owner, doc, user, 'DOWNLOAD')

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 200)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 200)

        self.client.force_login(owner)
        response = self.client.post(f'/documents/{doc.id}/revoke/{user.id}/')
        self.assertEqual(response.status_code, 302)

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/').status_code, 404)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 404)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 404)


class G3PermissionLevelTest(SecurityTestBase):
    def test_view_cannot_download_but_can_view(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)
        self.share(owner, doc, user, 'VIEW')

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 200)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 404)

    def test_download_permission_can_download(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)
        self.share(owner, doc, user, 'DOWNLOAD')

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 200)

    def test_sharee_cannot_change_sharing(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)
        self.share(owner, doc, user, 'DOWNLOAD')

        self.client.force_login(user)
        response = self.client.post(
            f'/documents/{doc.id}/share/',
            {'username': 'alice', 'permission': 'DOWNLOAD'},
        )
        self.assertEqual(response.status_code, 404)

    def test_view_only_cannot_fetch_non_inline_file_via_view_endpoint(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(
            owner,
            name='sheet.xlsx',
            data=b'PK\x03\x04fake-xlsx-content',
            content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        )
        self.share(owner, doc, user, 'VIEW')

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 404)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 404)

        self.client.force_login(owner)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 404)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 200)

    def test_permission_can_be_downgraded(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)
        self.share(owner, doc, user, 'DOWNLOAD')

        self.client.force_login(owner)
        self.client.post(
            f'/documents/{doc.id}/share/',
            {'username': 'bob', 'permission': 'VIEW'},
        )
        self.assertEqual(
            DocumentShare.objects.get(document=doc, shared_with=user).permission,
            'VIEW',
        )

        self.client.force_login(user)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 404)


class G4OwnershipTest(SecurityTestBase):
    def test_non_owner_cannot_share_revoke_or_delete(self):
        owner = self.make_user('alice')
        attacker = self.make_user('bob')
        victim = self.make_user('carol')
        doc = self.make_doc(owner)
        self.share(owner, doc, victim, 'VIEW')

        self.client.force_login(attacker)
        self.assertEqual(
            self.client.post(
                f'/documents/{doc.id}/share/',
                {'username': 'attacker', 'permission': 'VIEW'},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(f'/documents/{doc.id}/revoke/{victim.id}/').status_code, 404
        )
        self.assertEqual(self.client.post(f'/documents/{doc.id}/delete/').status_code, 404)

        self.assertTrue(Document.objects.filter(pk=doc.id).exists())
        self.assertTrue(DocumentShare.objects.filter(document=doc, shared_with=victim).exists())

    def test_admin_can_manage_other_document(self):
        owner = self.make_user('alice')
        admin = self.make_admin('admin')
        carol = self.make_user('carol')
        doc = self.make_doc(owner)

        self.client.force_login(admin)
        response = self.client.post(
            f'/documents/{doc.id}/share/',
            {'username': 'carol', 'permission': 'VIEW'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(DocumentShare.objects.filter(document=doc, shared_with=carol).exists())

    def test_admin_can_open_detail_but_not_read_content(self):
        owner = self.make_user('alice')
        admin = self.make_admin('admin')
        doc = self.make_doc(owner)

        self.client.force_login(admin)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/').status_code, 200)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/view/').status_code, 404)
        self.assertEqual(self.client.get(f'/documents/{doc.id}/download/').status_code, 404)


class G5AuditTest(SecurityTestBase):
    def test_every_action_writes_exactly_one_entry(self):
        owner = self.make_user('alice')
        user = self.make_user('bob')
        doc = self.make_doc(owner)

        self.client.force_login(owner)
        self.client.post(
            f'/documents/{doc.id}/share/', {'username': 'bob', 'permission': 'DOWNLOAD'}
        )

        self.client.force_login(user)
        self.client.get(f'/documents/{doc.id}/view/')
        self.client.get(f'/documents/{doc.id}/download/')

        self.client.force_login(owner)
        self.client.post(f'/documents/{doc.id}/revoke/{user.id}/')

        logs = AuditLog.objects.filter(document_id_snapshot=doc.id)
        for action in (
            AuditAction.UPLOAD,
            AuditAction.SHARE,
            AuditAction.VIEW,
            AuditAction.DOWNLOAD,
            AuditAction.REVOKE,
        ):
            self.assertEqual(logs.filter(action=action).count(), 1, action)

        ok, count, error = AuditLog.verify_chain()
        self.assertTrue(ok, error)
        self.assertEqual(count, AuditLog.objects.count())

    def test_audit_entries_cannot_be_updated_or_deleted(self):
        owner = self.make_user('alice')
        self.make_doc(owner)
        entry = AuditLog.objects.first()

        with self.assertRaises(PermissionError):
            AuditLog.objects.all().update(action='LOGIN')
        with self.assertRaises(PermissionError):
            AuditLog.objects.all().delete()
        with self.assertRaises(PermissionError):
            entry.save()

    def test_document_delete_keeps_audit_and_chain(self):
        owner = self.make_user('alice')
        doc = self.make_doc(owner)

        self.client.force_login(owner)
        self.client.post(f'/documents/{doc.id}/delete/')

        self.assertFalse(Document.objects.filter(pk=doc.id).exists())
        self.assertTrue(
            AuditLog.objects.filter(
                document_id_snapshot=doc.id, action=AuditAction.DELETE
            ).exists()
        )
        ok, _, error = AuditLog.verify_chain()
        self.assertTrue(ok, error)

    def test_raw_sql_tamper_is_detected(self):
        if connection.vendor == 'postgresql':
            self.skipTest('Postgres trigger blocks the raw UPDATE; see next test.')

        owner = self.make_user('alice')
        self.make_doc(owner)
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE audit_auditlog SET actor_username='mallory' WHERE sequence=1"
            )

        ok, _, _ = AuditLog.verify_chain()
        self.assertFalse(ok)

    def test_postgres_trigger_blocks_update(self):
        if connection.vendor != 'postgresql':
            self.skipTest('Only applies to Postgres.')

        owner = self.make_user('alice')
        self.make_doc(owner)
        with self.assertRaises(Exception):
            with transaction.atomic():
                with connection.cursor() as cursor:
                    cursor.execute(
                        "UPDATE audit_auditlog SET actor_username='mallory' WHERE sequence=1"
                    )
