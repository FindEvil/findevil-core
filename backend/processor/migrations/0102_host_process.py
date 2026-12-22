# Per-host rolled-up process inventory table.

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0101_collection_profile"),
    ]

    operations = [
        migrations.CreateModel(
            name="HostProcess",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("process_key", models.CharField(max_length=64)),
                ("name", models.CharField(db_index=True, max_length=255)),
                ("path", models.CharField(blank=True, default="", max_length=1024)),
                ("sha256", models.CharField(blank=True, db_index=True, default="", max_length=64)),
                ("sha1", models.CharField(blank=True, db_index=True, default="", max_length=40)),
                ("md5", models.CharField(blank=True, default="", max_length=32)),
                ("publisher", models.CharField(blank=True, default="", max_length=255)),
                ("sources", models.JSONField(blank=True, default=list)),
                ("source_counts", models.JSONField(blank=True, default=dict)),
                ("execution_count", models.IntegerField(default=0)),
                ("first_seen", models.DateTimeField(blank=True, db_index=True, null=True)),
                ("last_seen", models.DateTimeField(blank=True, db_index=True, null=True)),
                ("users", models.JSONField(blank=True, default=list)),
                ("parent_processes", models.JSONField(blank=True, default=list)),
                ("command_lines", models.JSONField(blank=True, default=list)),
                ("pid_instances", models.JSONField(blank=True, default=list)),
                ("is_lolbin", models.BooleanField(db_index=True, default=False)),
                ("detection_count", models.IntegerField(default=0)),
                ("tagged_malicious", models.IntegerField(default=0)),
                ("tagged_suspicious", models.IntegerField(default=0)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="host_processes",
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="host_processes",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "ordering": ["-last_seen", "-execution_count", "name"],
            },
        ),
        migrations.AddConstraint(
            model_name="hostprocess",
            constraint=models.UniqueConstraint(
                fields=("system", "process_key"),
                name="uniq_host_process_system_key",
            ),
        ),
        migrations.AddIndex(
            model_name="hostprocess",
            index=models.Index(fields=["system", "-last_seen"], name="hostproc_sys_last_seen"),
        ),
        migrations.AddIndex(
            model_name="hostprocess",
            index=models.Index(fields=["system", "-execution_count"], name="hostproc_sys_exec_cnt"),
        ),
        migrations.AddIndex(
            model_name="hostprocess",
            index=models.Index(fields=["system", "is_lolbin"], name="hostproc_sys_lolbin"),
        ),
    ]
