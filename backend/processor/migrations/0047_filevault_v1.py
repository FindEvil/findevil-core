from django.db import migrations, models
from django.db.models import Q


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0046_organization_storage_quota_compressedfile_cloud"),
    ]

    operations = [
        migrations.AddField(
            model_name="organization",
            name="filevault_enabled",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="organization",
            name="filevault_last_scan_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="organization",
            name="filevault_scan_progress",
            field=models.JSONField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="organization",
            name="filevault_scan_status",
            field=models.CharField(
                choices=[
                    ("idle", "Idle"),
                    ("scanning", "Scanning"),
                    ("completed", "Completed"),
                    ("partial", "Partial"),
                    ("failed", "Failed"),
                ],
                default="idle",
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="cloud_object_key",
            field=models.CharField(blank=True, default="", max_length=1024),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="collected_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="hash_sha256",
            field=models.CharField(blank=True, max_length=64, null=True),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="metadata",
            field=models.JSONField(blank=True, default=dict),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="original_path",
            field=models.CharField(blank=True, max_length=1024, null=True),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="status",
            field=models.CharField(
                choices=[
                    ("available", "Available"),
                    ("processing", "Processing"),
                    ("failed", "Failed"),
                    ("quota_rejected", "Quota Rejected"),
                ],
                default="processing",
                max_length=20,
            ),
        ),
        migrations.AddField(
            model_name="filevaultfile",
            name="storage_provider",
            field=models.CharField(
                blank=True,
                choices=[("platform", "Platform"), ("customer", "Customer")],
                default="",
                max_length=16,
            ),
        ),
        migrations.AlterField(
            model_name="filevaultfile",
            name="hash_md5",
            field=models.CharField(blank=True, max_length=32, null=True),
        ),
        migrations.AlterField(
            model_name="filevaultfile",
            name="path",
            field=models.CharField(blank=True, default="", max_length=1024),
        ),
        migrations.AlterField(
            model_name="filevaultfile",
            name="source",
            field=models.CharField(
                choices=[
                    ("mft", "MFT Resident Data"),
                    ("edr", "EDR Collection"),
                    ("4104", "PowerShell Script Block"),
                    ("registry", "Registry Value"),
                ],
                max_length=50,
            ),
        ),
        migrations.AlterModelOptions(
            name="filevaultfile",
            options={"ordering": ["-collected_at", "-created_at"]},
        ),
        migrations.AddConstraint(
            model_name="filevaultfile",
            constraint=models.UniqueConstraint(
                condition=Q(("hash_sha256__isnull", False)) & ~Q(("hash_sha256", "")),
                fields=("system", "hash_sha256"),
                name="uniq_filevault_system_sha256",
            ),
        ),
    ]
