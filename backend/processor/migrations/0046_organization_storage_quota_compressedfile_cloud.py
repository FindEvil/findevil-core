from django.db import migrations, models

import processor.models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0045_userprofile_auth_provider"),
    ]

    operations = [
        migrations.AddField(
            model_name="organization",
            name="storage_backend_mode",
            field=models.CharField(
                choices=[("platform", "Platform"), ("customer", "Customer")],
                default="platform",
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name="organization",
            name="storage_limit_bytes",
            field=models.BigIntegerField(default=53687091200),
        ),
        migrations.AddField(
            model_name="organization",
            name="storage_used_bytes",
            field=models.BigIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="compressedfile",
            name="cloud_object_key",
            field=models.CharField(blank=True, max_length=1024),
        ),
        migrations.AddField(
            model_name="compressedfile",
            name="sha256",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="compressedfile",
            name="size_bytes",
            field=models.BigIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="compressedfile",
            name="storage_provider",
            field=models.CharField(
                blank=True,
                choices=[("platform", "Platform"), ("customer", "Customer")],
                max_length=16,
            ),
        ),
        migrations.AlterField(
            model_name="compressedfile",
            name="file",
            field=models.FileField(
                blank=True,
                upload_to=processor.models.CompressedFile.get_upload_path,
            ),
        ),
    ]
