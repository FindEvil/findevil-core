import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0069_investigation_collection_hunt_feedback"),
    ]

    operations = [
        migrations.AlterField(
            model_name="detectionrun",
            name="processed_file",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.CASCADE,
                related_name="detection_runs",
                to="processor.processedfile",
            ),
        ),
    ]
