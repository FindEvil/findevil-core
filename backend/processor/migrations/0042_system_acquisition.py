import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0041_falcon_capabilities_snapshot"),
    ]

    operations = [
        migrations.CreateModel(
            name="SystemAcquisition",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("remote_path", models.CharField(max_length=1024)),
                ("local_filename", models.CharField(max_length=255)),
                ("local_path", models.CharField(max_length=1024)),
                ("sha256", models.CharField(blank=True, max_length=64)),
                ("size_bytes", models.BigIntegerField(default=0)),
                ("cloud_object_key", models.CharField(blank=True, max_length=1024)),
                ("cloud_uploaded_at", models.DateTimeField(blank=True, null=True)),
                ("cloud_upload_error", models.TextField(blank=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="acquisitions",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "ordering": ["-created_at"],
            },
        ),
    ]
