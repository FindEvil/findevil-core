"""Add sentinelone to FileVaultFile.source choices (threat file fetch)."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0079_sync_triage_index_and_lead_confidence"),
    ]

    operations = [
        migrations.AlterField(
            model_name="filevaultfile",
            name="source",
            field=models.CharField(
                choices=[
                    ("mft", "MFT Resident Data"),
                    ("edr", "EDR Collection"),
                    ("sentinelone", "SentinelOne Threat File"),
                    ("4104", "PowerShell Script Block"),
                    ("registry", "Registry Value"),
                ],
                max_length=50,
            ),
        ),
    ]
