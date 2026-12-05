from documents.tests.base import SecurityTestBase


class AuditAccessTest(SecurityTestBase):
    def test_non_owner_cannot_read_others_audit(self):
        owner = self.make_user('alice')
        attacker = self.make_user('bob')
        doc = self.make_doc(owner)

        self.client.force_login(attacker)
        response = self.client.get(f'/audit/?document={doc.id}')
        self.assertEqual(response.status_code, 403)

    def test_owner_can_read_own_audit(self):
        owner = self.make_user('alice')
        doc = self.make_doc(owner)

        self.client.force_login(owner)
        response = self.client.get(f'/audit/?document={doc.id}')
        self.assertEqual(response.status_code, 200)

    def test_admin_can_read_any_audit(self):
        owner = self.make_user('alice')
        admin = self.make_admin('admin')
        doc = self.make_doc(owner)

        self.client.force_login(admin)
        response = self.client.get(f'/audit/?document={doc.id}')
        self.assertEqual(response.status_code, 200)
