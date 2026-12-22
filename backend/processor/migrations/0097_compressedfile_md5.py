# Generated for image metadata ticket 1 (#538).

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0096_organization_cloud_bucket"),
    ]

    operations = [
        migrations.AddField(
            model_name="compressedfile",
            name="md5",
            field=models.CharField(blank=True, max_length=32),
        ),
    ]
