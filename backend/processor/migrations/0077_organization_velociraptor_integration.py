"""Add OrganizationVelociraptorIntegration and VelociraptorIntegrationAudit."""

import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("processor", "0076_organization_sentinelone_integration"),
    ]

    operations = [
        migrations.CreateModel(
            name="OrganizationVelociraptorIntegration",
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
                    "server_address",
                    models.CharField(
                        help_text=(
                            "Host or IP dialed for the Velociraptor API (form value, not YAML)."
                        ),
                        max_length=255,
                    ),
                ),
                (
                    "api_port",
                    models.PositiveIntegerField(
                        default=8001,
                        help_text=(
                            "API port dialed for the Velociraptor API (form value, not YAML)."
                        ),
                    ),
                ),
                (
                    "velociraptor_org_id",
                    models.CharField(
                        blank=True,
                        default="",
                        help_text=("Optional Velociraptor org id; blank means the default org."),
                        max_length=64,
                    ),
                ),
                ("api_client_name", models.CharField(blank=True, default="", max_length=255)),
                (
                    "api_client_yaml_encrypted",
                    models.TextField(
                        help_text=(
                            "Fernet ciphertext of the full api_client.yaml (never returned)."
                        )
                    ),
                ),
                ("client_cert_not_after", models.DateTimeField(blank=True, null=True)),
                (
                    "max_file_bytes",
                    models.BigIntegerField(default=4294967296),
                ),
                (
                    "max_collection_bytes",
                    models.BigIntegerField(default=21474836480),
                ),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("last_sync_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True)),
                (
                    "retries_paused",
                    models.BooleanField(
                        default=False,
                        help_text=(
                            "True after permanent failures (expired cert, permission denied) "
                            "until the user fixes credentials or verifies successfully."
                        ),
                    ),
                ),
                ("capabilities_snapshot", models.JSONField(blank=True, null=True)),
                ("capabilities_probed_at", models.DateTimeField(blank=True, null=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="velociraptor_integration",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization Velociraptor integration",
                "verbose_name_plural": "Organization Velociraptor integrations",
            },
        ),
        migrations.CreateModel(
            name="VelociraptorIntegrationAudit",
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
                    "action",
                    models.CharField(
                        choices=[
                            ("connect", "Connect"),
                            ("replace", "Replace"),
                            ("delete", "Delete"),
                            ("limit_change", "Limit change"),
                            ("manual_sync", "Manual sync"),
                            ("alert_import", "Alert import"),
                            ("collection_import", "Collection import"),
                        ],
                        max_length=32,
                    ),
                ),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("client_id", models.CharField(blank=True, default="", max_length=128)),
                ("flow_id", models.CharField(blank=True, default="", max_length=128)),
                ("details", models.JSONField(blank=True, default=dict)),
                (
                    "actor",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="velociraptor_integration_audits",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="velociraptor_integration_audits",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Velociraptor integration audit",
                "verbose_name_plural": "Velociraptor integration audits",
                "ordering": ["-created_at"],
            },
        ),
    ]
