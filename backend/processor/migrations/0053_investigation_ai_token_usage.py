from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0052_organization_investigation_ai_config"),
    ]

    operations = [
        migrations.CreateModel(
            name="InvestigationAiTokenUsage",
            fields=[
                ("id", models.CharField(max_length=36, primary_key=True, serialize=False)),
                ("created_at", models.DateTimeField(auto_now_add=True, db_index=True)),
                (
                    "phase",
                    models.CharField(db_index=True, default="investigation_copilot", max_length=64),
                ),
                ("prompt_tokens", models.PositiveIntegerField(default=0)),
                ("completion_tokens", models.PositiveIntegerField(default=0)),
                ("total_tokens", models.PositiveIntegerField(default=0)),
                ("model", models.CharField(blank=True, default="", max_length=128)),
                ("provider", models.CharField(blank=True, default="", max_length=64)),
                ("environment", models.CharField(blank=True, default="", max_length=32)),
                ("organization_id", models.IntegerField(blank=True, db_index=True, null=True)),
                (
                    "conversation_id",
                    models.CharField(blank=True, db_index=True, default="", max_length=64),
                ),
                ("host_or_endpoint", models.CharField(blank=True, default="", max_length=256)),
                ("metadata", models.JSONField(blank=True, default=dict)),
            ],
            options={
                "ordering": ["-created_at"],
            },
        ),
        migrations.AddIndex(
            model_name="investigationaitokenusage",
            index=models.Index(
                fields=["organization_id", "-created_at"],
                name="invtok_org_created",
            ),
        ),
    ]
