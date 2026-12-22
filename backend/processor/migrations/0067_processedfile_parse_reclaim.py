from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0066_system_ingest_progress"),
    ]

    operations = [
        migrations.AddField(
            model_name="processedfile",
            name="heartbeat_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="parse_generation",
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="parse_attempts",
            field=models.PositiveIntegerField(default=0),
        ),
    ]
