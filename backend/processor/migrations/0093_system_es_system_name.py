"""Add System.es_system_name and lock already-parsed systems to folder_path."""

from django.db import migrations, models
from django.db.models import Exists, F, OuterRef


def backfill_existing_es_system_name(apps, schema_editor):
    System = apps.get_model("processor", "System")
    ProcessedFile = apps.get_model("processor", "ProcessedFile")
    has_parsed_files = Exists(ProcessedFile.objects.filter(system_id=OuterRef("pk")))
    System.objects.filter(es_system_name="").exclude(folder_path="").annotate(
        has_pf=has_parsed_files
    ).filter(has_pf=True).update(es_system_name=F("folder_path"))


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0092_organizationosintintegration_provider_settings"),
    ]

    operations = [
        migrations.AddField(
            model_name="system",
            name="es_system_name",
            field=models.CharField(
                blank=True,
                default="",
                help_text="Canonical Elasticsearch system_name locked when parsing begins.",
                max_length=255,
            ),
        ),
        migrations.RunPython(backfill_existing_es_system_name, migrations.RunPython.noop),
    ]
