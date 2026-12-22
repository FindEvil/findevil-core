"""Velociraptor alerts model and integration import cursor (ticket E)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0080_filevault_source_sentinelone"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationvelociraptorintegration",
            name="alerts_high_water_mark",
            field=models.DateTimeField(
                blank=True,
                help_text="Newest alert timestamp successfully imported; incremental pulls overlap before this.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="organizationvelociraptorintegration",
            name="last_alerts_sync_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name="VelociraptorAlert",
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
                ("client_id", models.CharField(blank=True, default="", max_length=128)),
                ("name", models.CharField(max_length=512)),
                ("alert_timestamp", models.DateTimeField(db_index=True)),
                ("artifact", models.CharField(blank=True, default="", max_length=512)),
                ("flow_id", models.CharField(blank=True, default="", max_length=128)),
                ("event_data", models.JSONField(blank=True, default=dict)),
                ("event_data_truncated", models.BooleanField(default=False)),
                ("actioned", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="velociraptor_alerts",
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="velociraptor_alerts",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "verbose_name": "Velociraptor alert",
                "verbose_name_plural": "Velociraptor alerts",
                "ordering": ["-alert_timestamp", "-id"],
            },
        ),
        migrations.AddConstraint(
            model_name="velociraptoralert",
            constraint=models.UniqueConstraint(
                fields=("organization", "client_id", "name", "alert_timestamp", "flow_id"),
                name="uniq_velociraptor_alert_dedupe",
            ),
        ),
    ]
