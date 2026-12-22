"""Backfill blank organization folder_path values for unique Elasticsearch tenancy."""

from django.db import migrations


def backfill_blank_folder_paths(apps, schema_editor):
    Organization = apps.get_model("processor", "Organization")
    for org in Organization.objects.filter(folder_path="").iterator():
        org.folder_path = f"org_{org.id}"
        org.save(update_fields=["folder_path"])


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0059_investigation_auto_triage_phase5"),
    ]

    operations = [
        migrations.RunPython(backfill_blank_folder_paths, migrations.RunPython.noop),
    ]
