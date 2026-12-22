# Merge duplicate 0086 leaves that both join the same 0085 pair.

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0086_merge_duplicate_0085_leaves"),
        ("processor", "0086_merge_duplicate_0085_migration_leaves"),
    ]

    operations = []
