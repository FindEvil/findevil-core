# OSINT unified framework: integrations, cache, VT toggles

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0088_recordtag"),
    ]

    operations = [
        migrations.AddField(
            model_name="organizationvirustotalintegration",
            name="auto_enrich",
            field=models.BooleanField(
                default=False,
                help_text="When True, background flows may enrich without an explicit request.",
            ),
        ),
        migrations.AddField(
            model_name="organizationvirustotalintegration",
            name="enabled",
            field=models.BooleanField(
                default=False,
                help_text="When False, unified OSINT enrichment will not call VirusTotal.",
            ),
        ),
        migrations.AddField(
            model_name="organizationvirustotalintegration",
            name="quota_remaining",
            field=models.IntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="organizationvirustotalintegration",
            name="quota_reset_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="organizationvirustotalintegration",
            name="rate_limited_until",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.CreateModel(
            name="OrganizationOsintIntegration",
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
                ("provider_id", models.CharField(db_index=True, max_length=64)),
                ("api_base_url", models.URLField(blank=True, default="", max_length=512)),
                ("api_key_encrypted", models.TextField()),
                ("enabled", models.BooleanField(default=False)),
                ("auto_enrich", models.BooleanField(default=False)),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("verified_at", models.DateTimeField(blank=True, null=True)),
                ("last_test_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True)),
                ("quota_remaining", models.IntegerField(blank=True, null=True)),
                ("quota_reset_at", models.DateTimeField(blank=True, null=True)),
                ("rate_limited_until", models.DateTimeField(blank=True, null=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="osint_integrations",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization OSINT integration",
                "verbose_name_plural": "Organization OSINT integrations",
            },
        ),
        migrations.AddConstraint(
            model_name="organizationosintintegration",
            constraint=models.UniqueConstraint(
                fields=("organization", "provider_id"),
                name="uniq_org_osint_provider",
            ),
        ),
        migrations.CreateModel(
            name="OsintEnrichmentCache",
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
                ("provider_id", models.CharField(db_index=True, max_length=64)),
                ("ioc_type", models.CharField(db_index=True, max_length=16)),
                ("normalized_value", models.CharField(max_length=2048)),
                ("tags", models.JSONField(blank=True, default=list)),
                ("summary", models.TextField(blank=True)),
                ("payload", models.JSONField(blank=True, default=dict)),
                ("raw_status", models.CharField(default="ok", max_length=32)),
                ("fetched_at", models.DateTimeField(blank=True, null=True)),
                ("expires_at", models.DateTimeField(blank=True, db_index=True, null=True)),
                ("in_flight_at", models.DateTimeField(blank=True, null=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="osint_enrichment_cache",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "OSINT enrichment cache entry",
                "verbose_name_plural": "OSINT enrichment cache entries",
            },
        ),
        migrations.AddIndex(
            model_name="osintenrichmentcache",
            index=models.Index(
                fields=["organization", "provider_id", "ioc_type", "normalized_value"],
                name="osint_cache_lookup_idx",
            ),
        ),
        migrations.AddConstraint(
            model_name="osintenrichmentcache",
            constraint=models.UniqueConstraint(
                fields=("organization", "provider_id", "ioc_type", "normalized_value"),
                name="uniq_osint_cache_key",
            ),
        ),
    ]
