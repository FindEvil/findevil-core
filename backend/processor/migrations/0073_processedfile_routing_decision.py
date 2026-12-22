from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0072_merge_first_run_gate_and_triage_model_call"),
    ]

    operations = [
        migrations.AddField(
            model_name="processedfile",
            name="detected_type",
            field=models.CharField(
                blank=True,
                default="",
                help_text="File type from magic bytes when known (regf, evtx, mft, …).",
                max_length=64,
            ),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="routing_confidence",
            field=models.FloatField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="routing_decision",
            field=models.JSONField(
                blank=True,
                help_text="Full routing decision: parser, method, confidence, conflicts.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="processedfile",
            name="routing_method",
            field=models.CharField(
                blank=True,
                default="",
                help_text="How the parser was chosen: signature, name, extension, or none.",
                max_length=20,
            ),
        ),
    ]
