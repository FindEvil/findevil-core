# Generated manually for #525

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0097_bec_cloud_connectors"),
    ]

    operations = [
        migrations.AddField(
            model_name="diskimageprovenance",
            name="veeam_disk_stream_sha256",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddField(
            model_name="diskimageprovenance",
            name="veeam_inner_path",
            field=models.CharField(blank=True, default="", max_length=512),
        ),
        migrations.CreateModel(
            name="VeeamBackupProvenance",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("file_name", models.CharField(max_length=255)),
                ("size_bytes", models.BigIntegerField(default=0)),
                ("sha256", models.CharField(max_length=64)),
                ("format_version", models.IntegerField()),
                ("metadata_checksum_verified", models.BooleanField(default=False)),
                ("machine_name", models.CharField(blank=True, default="", max_length=255)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "system",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="veeam_backup_provenance",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "verbose_name_plural": "Veeam backup provenance",
            },
        ),
    ]
