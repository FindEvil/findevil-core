# Generated manually for ticket #642 (collection translation seam).

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0083_diskimageprovenance"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.AddField(
            model_name="acquisitionjob",
            name="plan",
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text="Sanitized collection plan snapshot (no secrets).",
            ),
        ),
        migrations.AddField(
            model_name="acquisitionjob",
            name="trigger",
            field=models.CharField(
                choices=[
                    ("manual", "Manual"),
                    ("auto", "Auto"),
                    ("agent_approved", "Agent approved"),
                ],
                default="manual",
                help_text="How this collection was started (manual, auto-collect, or agent-approved).",
                max_length=32,
            ),
        ),
        migrations.AlterField(
            model_name="acquisitionjob",
            name="provider",
            field=models.CharField(
                blank=True,
                choices=[
                    ("falcon", "Falcon"),
                    ("velociraptor", "Velociraptor"),
                    ("sentinelone", "SentinelOne"),
                    ("fortiedr", "FortiEDR"),
                    ("offline", "Offline"),
                ],
                default="",
                help_text="Acquisition source provider (falcon, velociraptor, …).",
                max_length=32,
            ),
        ),
        migrations.CreateModel(
            name="CollectionAuditEvent",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("event_type", models.CharField(max_length=64)),
                ("provider", models.CharField(blank=True, default="", max_length=32)),
                ("actor_label", models.CharField(blank=True, default="", max_length=64)),
                ("details", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "acquisition_job",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="audit_events",
                        to="processor.acquisitionjob",
                    ),
                ),
                (
                    "actor_user",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="collection_audit_events",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="collection_audit_events",
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="collection_audit_events",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "ordering": ["-created_at"],
                "indexes": [
                    models.Index(
                        fields=["organization", "created_at"],
                        name="processor_c_organiz_6a0f2d_idx",
                    ),
                    models.Index(
                        fields=["system", "created_at"],
                        name="processor_c_system__f3c21e_idx",
                    ),
                ],
            },
        ),
    ]
