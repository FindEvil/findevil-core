from django.db import migrations, models


def drop_stale_organization_tables(apps, schema_editor):
    """Remove empty org tables left by a failed partial migration (SQLite only)."""
    connection = schema_editor.connection
    if connection.vendor != "sqlite":
        return
    with connection.cursor() as cursor:
        for table in (
            "processor_organizationfalconintegration",
            "processor_organizationuser",
            "processor_organization",
        ):
            cursor.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=%s",
                [table],
            )
            if cursor.fetchone():
                cursor.execute(f"DROP TABLE {table}")


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0037_casefalconintegration"),
    ]

    operations = [
        migrations.RunPython(drop_stale_organization_tables, migrations.RunPython.noop),
        migrations.RenameModel(
            old_name="Case",
            new_name="Organization",
        ),
        migrations.RenameModel(
            old_name="CaseFalconIntegration",
            new_name="OrganizationFalconIntegration",
        ),
        migrations.RenameModel(
            old_name="CaseUser",
            new_name="OrganizationUser",
        ),
        migrations.RemoveConstraint(
            model_name="organizationuser",
            name="unique_case_username",
        ),
        migrations.RemoveIndex(
            model_name="recordcomment",
            name="recordcomment_case_es_lookup",
        ),
        migrations.RenameField(
            model_name="organizationfalconintegration",
            old_name="case",
            new_name="organization",
        ),
        migrations.RenameField(
            model_name="organizationuser",
            old_name="case",
            new_name="organization",
        ),
        migrations.RenameField(
            model_name="system",
            old_name="case",
            new_name="organization",
        ),
        migrations.RenameField(
            model_name="compressedfile",
            old_name="case",
            new_name="organization",
        ),
        migrations.RenameField(
            model_name="recordcomment",
            old_name="case",
            new_name="organization",
        ),
        migrations.AddConstraint(
            model_name="organizationuser",
            constraint=models.UniqueConstraint(
                fields=("organization", "username"),
                name="unique_organization_username",
            ),
        ),
        migrations.AddIndex(
            model_name="recordcomment",
            index=models.Index(
                fields=["organization", "es_index", "es_doc_id"],
                name="recordcomment_org_es_lookup",
            ),
        ),
        migrations.AlterModelOptions(
            name="organizationfalconintegration",
            options={
                "verbose_name": "Organization Falcon integration",
                "verbose_name_plural": "Organization Falcon integrations",
            },
        ),
    ]
