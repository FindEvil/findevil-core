# Replayable Investigation AI model calls (90-day purge via job cascade).

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0070_detectionrun_processed_file_optional"),
    ]

    operations = [
        migrations.CreateModel(
            name="InvestigationTriageModelCall",
            fields=[
                ("id", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("call_index", models.PositiveIntegerField()),
                ("messages", models.JSONField(default=list)),
                ("response_content", models.TextField(blank=True, default="")),
                ("response_tool_calls", models.JSONField(blank=True, default=list)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "job",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="model_calls",
                        to="processor.investigationtriagejob",
                    ),
                ),
            ],
            options={
                "ordering": ["call_index", "created_at"],
            },
        ),
        migrations.AddIndex(
            model_name="investigationtriagemodelcall",
            index=models.Index(fields=["job", "call_index"], name="invtrimodel_job_idx"),
        ),
    ]
