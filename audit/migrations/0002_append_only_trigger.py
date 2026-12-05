from django.db import migrations


def create_append_only_trigger(apps, schema_editor):
    if schema_editor.connection.vendor != 'postgresql':
        return
    schema_editor.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_auditlog_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'audit_auditlog is append-only and cannot be modified or deleted';
        END;
        $$ LANGUAGE plpgsql;

        DROP TRIGGER IF EXISTS trg_auditlog_immutable ON audit_auditlog;
        CREATE TRIGGER trg_auditlog_immutable
        BEFORE UPDATE OR DELETE ON audit_auditlog
        FOR EACH ROW EXECUTE FUNCTION prevent_auditlog_mutation();
        """
    )


def drop_append_only_trigger(apps, schema_editor):
    if schema_editor.connection.vendor != 'postgresql':
        return
    schema_editor.execute(
        """
        DROP TRIGGER IF EXISTS trg_auditlog_immutable ON audit_auditlog;
        DROP FUNCTION IF EXISTS prevent_auditlog_mutation();
        """
    )


class Migration(migrations.Migration):
    dependencies = [
        ('audit', '0001_initial'),
    ]

    operations = [
        migrations.RunPython(create_append_only_trigger, reverse_code=drop_append_only_trigger),
    ]
