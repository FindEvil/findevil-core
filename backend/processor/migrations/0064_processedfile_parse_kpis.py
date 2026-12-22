import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0063_organization_virustotal_integration"),
    ]

    operations = [
        migrations.AddField(
            model_name="processedfile",
            name="acquisition_job",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="processed_files",
                to="processor.acquisitionjob",
            ),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="duration_ms",
            field=models.BigIntegerField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="size_bytes",
            field=models.BigIntegerField(blank=True, null=True),
        ),
        migrations.AlterField(
            model_name="processedfile",
            name="started_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
