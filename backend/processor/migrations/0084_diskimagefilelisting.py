"""Add DiskImageFileListing store for disk-image file listing (#513)."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0083_diskimageprovenance"),
    ]

    operations = [
        migrations.CreateModel(
            name="DiskImageFileListing",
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
                ("image_id", models.CharField(max_length=128)),
                ("partition_index", models.IntegerField()),
                ("entry_number", models.BigIntegerField()),
                ("sequence", models.IntegerField()),
                ("full_path", models.CharField(max_length=2048)),
                ("name", models.CharField(max_length=512)),
                (
                    "type",
                    models.CharField(
                        choices=[("file", "File"), ("folder", "Folder")],
                        max_length=16,
                    ),
                ),
                ("size", models.BigIntegerField(default=0)),
                ("is_deleted", models.BooleanField(default=False)),
                ("created", models.DateTimeField(blank=True, null=True)),
                ("modified", models.DateTimeField(blank=True, null=True)),
                ("accessed", models.DateTimeField(blank=True, null=True)),
                ("mft_modified", models.DateTimeField(blank=True, null=True)),
                (
                    "source",
                    models.CharField(
                        choices=[
                            ("mft", "MFT"),
                            ("directory_walk", "Directory walk"),
                        ],
                        max_length=32,
                    ),
                ),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="disk_image_file_listings",
                        to="processor.organization",
                    ),
                ),
                (
                    "system",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="disk_image_file_listings",
                        to="processor.system",
                    ),
                ),
            ],
            options={
                "verbose_name": "disk image file listing",
                "verbose_name_plural": "disk image file listings",
            },
        ),
        migrations.AddConstraint(
            model_name="diskimagefilelisting",
            constraint=models.UniqueConstraint(
                fields=(
                    "system",
                    "image_id",
                    "partition_index",
                    "entry_number",
                    "sequence",
                ),
                name="uniq_disk_image_listing_entry",
            ),
        ),
        migrations.AddIndex(
            model_name="diskimagefilelisting",
            index=models.Index(
                fields=["system", "partition_index"],
                name="di_listing_sys_part_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="diskimagefilelisting",
            index=models.Index(
                fields=["system", "is_deleted"],
                name="di_listing_sys_del_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="diskimagefilelisting",
            index=models.Index(
                fields=["system", "full_path"],
                name="di_listing_sys_path_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="diskimagefilelisting",
            index=models.Index(
                fields=["system", "name"],
                name="di_listing_sys_name_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="diskimagefilelisting",
            index=models.Index(
                fields=["organization", "system"],
                name="di_listing_org_sys_idx",
            ),
        ),
    ]
