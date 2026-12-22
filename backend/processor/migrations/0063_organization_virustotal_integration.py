# Generated manually for OrganizationVirusTotalIntegration

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0062_investigation_triage_malware_decode_child"),
    ]

    operations = [
        migrations.CreateModel(
            name="OrganizationVirusTotalIntegration",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                (
                    "api_base_url",
                    models.URLField(default="https://www.virustotal.com/api/v3", max_length=512),
                ),
                ("api_key_encrypted", models.TextField()),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("verified_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="virustotal_integration",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization VirusTotal integration",
                "verbose_name_plural": "Organization VirusTotal integrations",
            },
        ),
    ]
