from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0091_ipinfo_lite_mmdb"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationosintintegration",
            name="provider_settings",
            field=models.JSONField(
                blank=True,
                default=dict,
                help_text="Provider-specific non-secret state (e.g. GreyNoise API tier).",
            ),
        ),
    ]
