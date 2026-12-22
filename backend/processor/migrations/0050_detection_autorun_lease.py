# Generated for DetectionAutorunLease

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0049_organizationidentity"),
    ]

    operations = [
        migrations.CreateModel(
            name="DetectionAutorunLease",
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
                ("needs_rerun", models.BooleanField(default=False)),
                ("include_sysmon", models.BooleanField(default=False)),
                ("generation", models.PositiveIntegerField(default=0)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "active_run",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="processor.detectionrun",
                    ),
                ),
                (
                    "latest_processed_file",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to="processor.processedfile",
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="detection_autorun_leases",
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="detection_autorun_leases",
                        to="processor.system",
                    ),
                ),
            ],
        ),
        migrations.AddConstraint(
            model_name="detectionautorunlease",
            constraint=models.UniqueConstraint(
                fields=("organization", "system"),
                name="uniq_detection_autorun_lease_org_system",
            ),
        ),
    ]
