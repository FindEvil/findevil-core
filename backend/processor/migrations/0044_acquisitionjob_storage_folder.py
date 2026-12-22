from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0043_acquisition_job"),
    ]

    operations = [
        migrations.AddField(
            model_name="acquisitionjob",
            name="storage_folder",
            field=models.CharField(
                blank=True,
                help_text="Subfolder under acquisitions/{edr}/ in org cloud storage for this job run.",
                max_length=255,
            ),
        ),
    ]
