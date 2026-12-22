from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0065_investigationdecodestageartifact_created_by"),
    ]

    operations = [
        migrations.AddField(
            model_name="system",
            name="ingest_progress",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
