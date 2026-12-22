# Generated for #667 T6 case Elasticsearch archive/restore.

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0093_system_es_system_name"),
    ]

    operations = [
        migrations.CreateModel(
            name="CaseElasticsearchArchive",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("case_name", models.CharField(db_index=True, max_length=255)),
                ("snapshot_name", models.CharField(max_length=255)),
                ("snapshot_repo", models.CharField(default="fe_s3_snapshots", max_length=128)),
                (
                    "status",
                    models.CharField(
                        choices=[
                            ("planned", "Planned"),
                            ("copying", "Copying"),
                            ("snapshotting", "Snapshotting"),
                            ("live_delete", "Live delete"),
                            ("completed", "Completed"),
                            ("failed", "Failed"),
                        ],
                        default="planned",
                        max_length=32,
                    ),
                ),
                ("index_stats", models.JSONField(blank=True, default=dict)),
                ("error_message", models.TextField(blank=True)),
                ("started_at", models.DateTimeField(auto_now_add=True)),
                ("completed_at", models.DateTimeField(blank=True, null=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="elasticsearch_archives",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Case Elasticsearch archive",
                "verbose_name_plural": "Case Elasticsearch archives",
                "ordering": ["-started_at"],
            },
        ),
    ]
