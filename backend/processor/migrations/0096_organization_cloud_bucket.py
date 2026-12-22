# Unified organization cloud buckets (storage + intake).

import django.db.models.deletion
from django.db import migrations, models


def _migrate_legacy_buckets(apps, schema_editor):
    CloudBucket = apps.get_model("processor", "OrganizationCloudBucket")
    StorageBackend = apps.get_model("processor", "OrganizationStorageBackend")
    IntakeBucket = apps.get_model("processor", "OrganizationIntakeBucket")
    IntakePull = apps.get_model("processor", "IntakePull")

    intake_id_map: dict[int, int] = {}
    for legacy in IntakeBucket.objects.all().order_by("id"):
        cloud = CloudBucket.objects.create(
            organization_id=legacy.organization_id,
            name=legacy.name or "",
            provider=legacy.provider,
            config=dict(legacy.config or {}),
            credentials_encrypted=legacy.credentials_encrypted,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=legacy.verified_at,
            last_test_at=legacy.last_test_at,
            last_error=legacy.last_error or "",
        )
        intake_id_map[legacy.id] = cloud.id

    for legacy in StorageBackend.objects.all():
        CloudBucket.objects.create(
            organization_id=legacy.organization_id,
            name="Evidence storage",
            provider=legacy.provider,
            config=dict(legacy.config or {}),
            credentials_encrypted=legacy.credentials_encrypted,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=legacy.verified_at,
            last_test_at=legacy.last_test_at,
            last_error=legacy.last_error or "",
        )

    for pull in IntakePull.objects.all():
        legacy_id = pull.intake_bucket_id
        if legacy_id in intake_id_map:
            pull.cloud_bucket_id = intake_id_map[legacy_id]
            pull.save(update_fields=["cloud_bucket_id"])


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0095_organization_intake_bucket"),
    ]

    operations = [
        migrations.CreateModel(
            name="OrganizationCloudBucket",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("name", models.CharField(blank=True, max_length=128)),
                (
                    "provider",
                    models.CharField(
                        choices=[
                            ("aws_s3", "AWS S3"),
                            ("azure_blob", "Azure Blob Storage"),
                            ("gcp_gcs", "Google Cloud Storage"),
                            ("oracle_oss", "Oracle Object Storage"),
                        ],
                        max_length=32,
                    ),
                ),
                ("config", models.JSONField(blank=True, default=dict)),
                ("credentials_encrypted", models.TextField()),
                ("allow_storage", models.BooleanField(default=False)),
                ("allow_intake", models.BooleanField(default=False)),
                ("is_active_storage", models.BooleanField(default=False)),
                ("verified_at", models.DateTimeField(blank=True, null=True)),
                ("last_test_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="cloud_buckets",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization cloud bucket",
                "verbose_name_plural": "Organization cloud buckets",
                "ordering": ["-updated_at", "-id"],
            },
        ),
        migrations.AddConstraint(
            model_name="organizationcloudbucket",
            constraint=models.CheckConstraint(
                check=models.Q(("allow_storage", True)) | models.Q(("allow_intake", True)),
                name="cloud_bucket_has_role",
            ),
        ),
        migrations.AddConstraint(
            model_name="organizationcloudbucket",
            constraint=models.UniqueConstraint(
                condition=models.Q(("is_active_storage", True)),
                fields=("organization",),
                name="uniq_active_storage_cloud_bucket_per_org",
            ),
        ),
        migrations.AddField(
            model_name="intakepull",
            name="cloud_bucket",
            field=models.ForeignKey(
                null=True,
                on_delete=django.db.models.deletion.CASCADE,
                related_name="pulls",
                to="processor.organizationcloudbucket",
            ),
        ),
        migrations.RunPython(_migrate_legacy_buckets, migrations.RunPython.noop),
        migrations.RemoveIndex(
            model_name="intakepull",
            name="idx_intake_pull_bucket_key",
        ),
        migrations.RemoveConstraint(
            model_name="intakepull",
            name="uniq_intake_pull_manifest_per_system_bucket",
        ),
        migrations.RemoveField(
            model_name="intakepull",
            name="intake_bucket",
        ),
        migrations.AlterField(
            model_name="intakepull",
            name="cloud_bucket",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="pulls",
                to="processor.organizationcloudbucket",
            ),
        ),
        migrations.AddIndex(
            model_name="intakepull",
            index=models.Index(
                fields=["cloud_bucket", "object_key", "status"],
                name="idx_intake_pull_bucket_key",
            ),
        ),
        migrations.AddConstraint(
            model_name="intakepull",
            constraint=models.UniqueConstraint(
                condition=~models.Q(manifest_sha256=""),
                fields=("system", "cloud_bucket", "manifest_sha256"),
                name="uniq_intake_pull_manifest_per_system_bucket",
            ),
        ),
    ]
