"""
Align UserProfile with auth_provider / organization columns.

Some dev databases applied a removed 0033_organization_userprofile migration;
others only have user + avatar from 0033_userprofile. Add missing columns when
needed and register fields in Django state.
"""

import django.db.models.deletion
from django.db import migrations, models


def add_userprofile_columns_if_missing(apps, schema_editor):
    connection = schema_editor.connection
    table = "processor_userprofile"
    with connection.cursor() as cursor:
        if connection.vendor == "sqlite":
            cursor.execute(f'PRAGMA table_info("{table}")')
            cols = {row[1] for row in cursor.fetchall()}
        else:
            cursor.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_name = %s
                """,
                [table],
            )
            cols = {row[0] for row in cursor.fetchall()}

        if "auth_provider" not in cols:
            if connection.vendor == "sqlite":
                cursor.execute(
                    f'ALTER TABLE "{table}" '
                    "ADD COLUMN auth_provider varchar(20) NOT NULL DEFAULT 'local'"
                )
            else:
                cursor.execute(
                    f'ALTER TABLE "{table}" '
                    "ADD COLUMN auth_provider varchar(20) NOT NULL DEFAULT 'local'"
                )

        if "organization_id" not in cols:
            if connection.vendor == "sqlite":
                cursor.execute(
                    f'ALTER TABLE "{table}" '
                    "ADD COLUMN organization_id bigint NULL "
                    'REFERENCES "processor_organization" ("id") '
                    "DEFERRABLE INITIALLY DEFERRED"
                )
            else:
                cursor.execute(
                    f'ALTER TABLE "{table}" '
                    "ADD COLUMN organization_id bigint NULL "
                    "REFERENCES processor_organization (id) DEFERRABLE INITIALLY DEFERRED"
                )


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0044_acquisitionjob_storage_folder"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.RunPython(add_userprofile_columns_if_missing, noop_reverse),
            ],
            state_operations=[
                migrations.AddField(
                    model_name="userprofile",
                    name="auth_provider",
                    field=models.CharField(default="local", max_length=20),
                ),
                migrations.AddField(
                    model_name="userprofile",
                    name="organization",
                    field=models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="user_profiles",
                        to="processor.organization",
                    ),
                ),
            ],
        ),
    ]
