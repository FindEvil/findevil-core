from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0073_processedfile_routing_decision"),
    ]

    operations = [
        migrations.AddField(
            model_name="processedfile",
            name="error_class",
            field=models.CharField(
                blank=True,
                default="",
                help_text="Stable class: transient, parse, unsupported, timeout, io, unknown.",
                max_length=32,
            ),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="quarantine_reason",
            field=models.TextField(blank=True, default=""),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="quarantined",
            field=models.BooleanField(
                default=False,
                help_text="Deterministic failures are set aside with a reason (not retried).",
            ),
        ),
        migrations.AlterField(
            model_name="processedfile",
            name="status",
            field=models.CharField(
                choices=[
                    ("PENDING", "Pending"),
                    ("PARSING", "Parsing"),
                    ("COMPLETED", "Completed"),
                    ("PARTIAL", "Partial"),
                    ("FAILED", "Failed"),
                    ("UNSUPPORTED", "Unsupported"),
                ],
                default="PENDING",
                max_length=20,
            ),
        ),
    ]
