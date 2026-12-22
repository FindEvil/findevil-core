"""Velociraptor collection import: provider/provenance, recorded storage, idempotency."""

import django.db.models.deletion
from django.db import migrations, models


def backfill_acquisition_provider(apps, schema_editor):
    AcquisitionJob = apps.get_model("processor", "AcquisitionJob")
    AcquisitionJob.objects.filter(source="edr", provider="").update(provider="falcon")
    AcquisitionJob.objects.filter(source="offline", provider="").update(provider="offline")


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0081_velociraptor_alerts"),
    ]

    operations = [
        migrations.AddField(
            model_name="acquisitionjob",
            name="provider",
            field=models.CharField(
                blank=True,
                choices=[
                    ("falcon", "Falcon"),
                    ("velociraptor", "Velociraptor"),
                    ("sentinelone", "SentinelOne"),
                    ("offline", "Offline"),
                ],
                default="",
                help_text="Acquisition source provider (falcon, velociraptor, …).",
                max_length=32,
            ),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="provenance_artifacts",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="provenance_client_id",
            field=models.CharField(blank=True, default="", max_length=128),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="provenance_collected_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="provenance_flow_id",
            field=models.CharField(blank=True, default="", max_length=128),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="provenance_server",
            field=models.CharField(blank=True, default="", max_length=255),
        ),
        migrations.AddField(
            model_name="systemacquisition",
            name="storage_bucket",
            field=models.CharField(
                blank=True,
                default="",
                help_text="Recorded bucket name at upload time; later downloads use this, not today's resolver.",
                max_length=255,
            ),
        ),
        migrations.AddField(
            model_name="systemacquisition",
            name="storage_provider",
            field=models.CharField(
                blank=True,
                choices=[("platform", "Platform"), ("customer", "Customer")],
                default="",
                help_text="Recorded bucket kind at upload time (platform or customer).",
                max_length=16,
            ),
        ),
        migrations.RunPython(backfill_acquisition_provider, noop_reverse),
        migrations.CreateModel(
            name="VelociraptorImportedFile",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("client_id", models.CharField(max_length=128)),
                ("flow_id", models.CharField(max_length=128)),
                ("normalized_path", models.CharField(max_length=1024)),
                ("sha256", models.CharField(blank=True, default="", max_length=64)),
                ("size_bytes", models.BigIntegerField(default=0)),
                ("uploaded", models.BooleanField(default=False)),
                ("part_path", models.CharField(blank=True, default="", max_length=1024)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "job",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="velociraptor_imported_files",
                        to="processor.acquisitionjob",
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="velociraptor_imported_files",
                        to="processor.organization",
                    ),
                ),
                (
                    "system_acquisition",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="velociraptor_imports",
                        to="processor.systemacquisition",
                    ),
                ),
            ],
            options={
                "verbose_name": "Velociraptor imported file",
                "verbose_name_plural": "Velociraptor imported files",
            },
        ),
        migrations.AddConstraint(
            model_name="velociraptorimportedfile",
            constraint=models.UniqueConstraint(
                fields=("organization", "client_id", "flow_id", "normalized_path"),
                name="uniq_velociraptor_imported_file",
            ),
        ),
    ]
