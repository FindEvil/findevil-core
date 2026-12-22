import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0096_organization_cloud_bucket"),
    ]

    operations = [
        migrations.CreateModel(
            name="BecEvidenceBatch",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("provider", models.CharField(db_index=True, max_length=32)),
                ("source_id", models.CharField(db_index=True, max_length=64)),
                ("window_start", models.DateTimeField(blank=True, null=True)),
                ("window_end", models.DateTimeField(blank=True, null=True)),
                ("collected_at", models.DateTimeField(db_index=True)),
                ("payload_sha256", models.CharField(db_index=True, max_length=64)),
                ("record_count", models.PositiveIntegerField(default=0)),
                ("payload", models.JSONField()),
                ("api_endpoint", models.CharField(blank=True, max_length=512)),
                ("tenant_or_customer_id", models.CharField(blank=True, max_length=128)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="bec_evidence_batches",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "ordering": ["-collected_at"],
            },
        ),
        migrations.CreateModel(
            name="OrganizationGoogleWorkspaceBecIntegration",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("primary_domain", models.CharField(blank=True, max_length=255)),
                ("customer_id", models.CharField(blank=True, max_length=64)),
                ("impersonate_admin", models.EmailField(blank=True, max_length=254)),
                (
                    "service_account_client_id",
                    models.CharField(
                        blank=True,
                        help_text="Find Evil service account numeric client ID shown to client admins.",
                        max_length=64,
                    ),
                ),
                ("authorization_status", models.CharField(default="not_connected", max_length=32)),
                (
                    "connection_status",
                    models.CharField(
                        choices=[
                            ("not_connected", "Not connected"),
                            ("awaiting_admin", "Awaiting admin"),
                            ("connected", "Connected"),
                            ("partially_connected", "Partially connected"),
                            ("revoked", "Revoked by client"),
                            ("disconnected", "Disconnected"),
                        ],
                        default="not_connected",
                        max_length=32,
                    ),
                ),
                ("source_gaps", models.JSONField(blank=True, default=dict)),
                ("collection_cursors", models.JSONField(blank=True, default=dict)),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("last_connection_test_at", models.DateTimeField(blank=True, null=True)),
                ("last_collection_at", models.DateTimeField(blank=True, null=True)),
                ("scheduled_collection_enabled", models.BooleanField(default=True)),
                ("last_error", models.TextField(blank=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="google_workspace_bec_integration",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization Google Workspace BEC integration",
                "verbose_name_plural": "Organization Google Workspace BEC integrations",
            },
        ),
        migrations.CreateModel(
            name="OrganizationMicrosoft365BecIntegration",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "cloud_region",
                    models.CharField(
                        choices=[
                            ("commercial", "Microsoft 365 (Worldwide / Commercial)"),
                            ("gcc", "GCC"),
                            ("gcc_high", "GCC High"),
                            ("dod", "DoD"),
                            ("custom", "Custom (advanced)"),
                        ],
                        default="commercial",
                        max_length=32,
                    ),
                ),
                ("custom_login_url", models.URLField(blank=True, default="", max_length=512)),
                ("custom_graph_url", models.URLField(blank=True, default="", max_length=512)),
                ("custom_manage_url", models.URLField(blank=True, default="", max_length=512)),
                ("tenant_id", models.CharField(blank=True, db_index=True, max_length=64)),
                ("consent_status", models.CharField(default="not_connected", max_length=32)),
                ("consent_at", models.DateTimeField(blank=True, null=True)),
                ("admin_consent_state", models.CharField(blank=True, max_length=128)),
                (
                    "connection_status",
                    models.CharField(
                        choices=[
                            ("not_connected", "Not connected"),
                            ("awaiting_admin", "Awaiting admin"),
                            ("connected", "Connected"),
                            ("partially_connected", "Partially connected"),
                            ("revoked", "Revoked by client"),
                            ("disconnected", "Disconnected"),
                        ],
                        default="not_connected",
                        max_length=32,
                    ),
                ),
                ("source_gaps", models.JSONField(blank=True, default=dict)),
                ("collection_cursors", models.JSONField(blank=True, default=dict)),
                ("connected_at", models.DateTimeField(blank=True, null=True)),
                ("last_connection_test_at", models.DateTimeField(blank=True, null=True)),
                ("last_collection_at", models.DateTimeField(blank=True, null=True)),
                ("scheduled_collection_enabled", models.BooleanField(default=True)),
                ("last_error", models.TextField(blank=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="microsoft365_bec_integration",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization Microsoft 365 BEC integration",
                "verbose_name_plural": "Organization Microsoft 365 BEC integrations",
            },
        ),
        migrations.AddIndex(
            model_name="becevidencebatch",
            index=models.Index(
                fields=["organization", "provider", "source_id"],
                name="idx_bec_evidence_org_prov_src",
            ),
        ),
    ]
