# IPinfo Lite MMDB deployment metadata (singleton)

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0090_auth_security_models"),
    ]

    operations = [
        migrations.CreateModel(
            name="OsintIpinfoLiteMmdb",
            fields=[
                (
                    "id",
                    models.PositiveSmallIntegerField(default=1, primary_key=True, serialize=False),
                ),
                ("file_path", models.CharField(blank=True, default="", max_length=1024)),
                ("sha256_hex", models.CharField(blank=True, default="", max_length=64)),
                ("dataset_date", models.DateField(blank=True, null=True)),
                ("source", models.CharField(blank=True, default="", max_length=32)),
                ("installed_at", models.DateTimeField(blank=True, null=True)),
            ],
            options={
                "verbose_name": "IPinfo Lite MMDB deployment",
                "verbose_name_plural": "IPinfo Lite MMDB deployments",
            },
        ),
    ]
