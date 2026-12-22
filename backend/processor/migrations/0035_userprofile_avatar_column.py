"""
Ensure processor_userprofile.avatar exists.

If 0033 was --fake-applied, CreateModel never ran and the table may lack `avatar`.
0034's backfill touches UserProfile and requires this column.
"""

from django.db import migrations


def add_avatar_column_if_missing(apps, schema_editor):
    from django.db import connection

    table = "processor_userprofile"
    with connection.cursor() as cursor:
        if connection.vendor == "sqlite":
            cursor.execute(f'PRAGMA table_info("{table}")')
            cols = [row[1] for row in cursor.fetchall()]
        else:
            cursor.execute(
                """
                SELECT column_name FROM information_schema.columns
                WHERE table_name = %s
                """,
                [table],
            )
            cols = [row[0] for row in cursor.fetchall()]

        if "avatar" in cols:
            return

        # Matches Django ImageField default (max_length=100) on SQLite/Postgres.
        cursor.execute(f'ALTER TABLE "{table}" ADD COLUMN avatar varchar(100) NULL')


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0033_userprofile"),
    ]

    operations = [
        migrations.RunPython(add_avatar_column_if_missing, noop_reverse),
    ]
