"""Add OrganizationSentinelOneIntegration for org-scoped S1 connect."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0075_falcon_integration_api_region"),
    ]

    operations = [
        migrations.CreateModel(
            name="OrganizationSentinelOneIntegration",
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
                    "selection",
                    models.CharField(
                        choices=[
                            ("console_url", "Console URL"),
                            ("custom", "Custom (advanced)"),
                        ],
                        default="console_url",
                        help_text="console_url (recognized host) or custom (advanced).",
                        max_length=32,
                    ),
                ),
                (
                    "console_url",
                    models.URLField(
                        help_text="Normalized https origin for the SentinelOne console.",
                        max_length=512,
                    ),
                ),
                ("site_id", models.CharField(max_length=64)),
                ("site_name", models.CharField(blank=True, max_length=255)),
                ("api_token_encrypted", models.TextField()),
                ("token_created_at", models.DateTimeField(blank=True, null=True)),
                ("token_expires_at", models.DateTimeField(blank=True, null=True)),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("last_sync_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True)),
                ("capabilities_snapshot", models.JSONField(blank=True, null=True)),
                ("capabilities_probed_at", models.DateTimeField(blank=True, null=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="sentinelone_integration",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization SentinelOne integration",
                "verbose_name_plural": "Organization SentinelOne integrations",
            },
        ),
    ]
