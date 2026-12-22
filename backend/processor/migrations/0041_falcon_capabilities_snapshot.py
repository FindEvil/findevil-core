from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0040_organization_setup_and_storage"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationfalconintegration",
            name="capabilities_snapshot",
            field=models.JSONField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="organizationfalconintegration",
            name="capabilities_probed_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
