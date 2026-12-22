"""Add Falcon api_region and backfill from stored api_base_url."""

from django.db import migrations, models


def _region_code_from_base_url(url: str) -> str:
    normalized = (url or "").strip().rstrip("/").lower()
    mapping = {
        "https://api.crowdstrike.com": "us-1",
        "https://api.us-2.crowdstrike.com": "us-2",
        "https://api.eu-1.crowdstrike.com": "eu-1",
        "https://api.laggar.gcw.crowdstrike.com": "us-gov-1",
        "https://api.us-gov-2.crowdstrike.mil": "us-gov-2",
    }
    return mapping.get(normalized, "custom" if normalized else "us-1")


def forwards_backfill_api_region(apps, schema_editor):
    OrganizationFalconIntegration = apps.get_model("processor", "OrganizationFalconIntegration")
    for row in OrganizationFalconIntegration.objects.all().iterator():
        region = _region_code_from_base_url(row.api_base_url)
        if row.api_region != region:
            row.api_region = region
            row.save(update_fields=["api_region"])


def backwards_noop(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0074_processedfile_parse_status_fields"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationfalconintegration",
            name="api_region",
            field=models.CharField(
                choices=[
                    ("us-1", "US-1"),
                    ("us-2", "US-2"),
                    ("eu-1", "EU-1"),
                    ("us-gov-1", "US-GOV-1"),
                    ("us-gov-2", "US-GOV-2"),
                    ("custom", "Custom"),
                ],
                default="us-1",
                help_text=(
                    "Falcon cloud region code (us-1, us-2, eu-1, us-gov-1, us-gov-2, custom)."
                ),
                max_length=32,
            ),
        ),
        migrations.RunPython(forwards_backfill_api_region, backwards_noop),
    ]
