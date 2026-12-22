"""Add DiskImageProvenance for extracted $MFT rows (#512)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0082_velociraptor_collection_import"),
    ]

    operations = [
        migrations.CreateModel(
            name="DiskImageProvenance",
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
                ("image_name", models.CharField(max_length=255)),
                ("image_size_bytes", models.BigIntegerField(default=0)),
                (
                    "image_sha256",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text="SHA-256 over piece hashes in order (interim until #542).",
                        max_length=64,
                    ),
                ),
                (
                    "piece_sha256s",
                    models.JSONField(
                        blank=True,
                        default=list,
                        help_text="SHA-256 of each uploaded piece in order.",
                    ),
                ),
                ("ewf_stored_hashes", models.JSONField(blank=True, null=True)),
                ("ewf_hashes_verified", models.BooleanField(blank=True, null=True)),
                ("partition_index", models.IntegerField()),
                ("partition_offset", models.BigIntegerField()),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "processed_file",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="disk_image_provenance",
                        to="processor.processedfile",
                    ),
                ),
            ],
            options={
                "verbose_name_plural": "disk image provenance",
            },
        ),
    ]
