import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0051_investigation_assistant"),
    ]

    operations = [
        migrations.CreateModel(
            name="OrganizationInvestigationAiConfig",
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
                    "provider",
                    models.CharField(
                        choices=[
                            ("openai_compatible", "OpenAI-compatible"),
                            ("anthropic", "Anthropic (Claude)"),
                            ("gemini", "Google Gemini"),
                        ],
                        max_length=32,
                    ),
                ),
                ("model_name", models.CharField(blank=True, default="", max_length=128)),
                ("base_url", models.CharField(blank=True, default="", max_length=512)),
                ("api_key_encrypted", models.TextField()),
                ("verified_at", models.DateTimeField(blank=True, null=True)),
                ("last_test_at", models.DateTimeField(blank=True, null=True)),
                ("last_error", models.TextField(blank=True, default="")),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "organization",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="investigation_ai_config",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "verbose_name": "Organization Investigation AI config",
                "verbose_name_plural": "Organization Investigation AI configs",
            },
        ),
    ]
