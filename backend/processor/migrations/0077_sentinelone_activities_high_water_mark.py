"""Add activities high-water mark for SentinelOne incremental Activities sync."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0076_organization_sentinelone_integration"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationsentineloneintegration",
            name="activities_high_water_mark",
            field=models.DateTimeField(
                blank=True,
                help_text=(
                    "Max activity createdAt imported; next Activities sync uses "
                    "createdAt__gte from this."
                ),
                null=True,
            ),
        ),
    ]
