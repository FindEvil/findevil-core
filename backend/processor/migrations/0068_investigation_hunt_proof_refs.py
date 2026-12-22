from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0067_processedfile_parse_reclaim"),
    ]

    operations = [
        migrations.AddField(
            model_name="investigationlead",
            name="confidence",
            field=models.CharField(blank=True, max_length=8, null=True),
        ),
        migrations.AddField(
            model_name="investigationlead",
            name="confidence_reason",
            field=models.TextField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="investigationlead",
            name="evidence_not_checked",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="investigationlead",
            name="hunt_step_id",
            field=models.CharField(blank=True, max_length=64, null=True),
        ),
        migrations.AddField(
            model_name="investigationlead",
            name="observed_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="investigationlead",
            name="proof_refs",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="investigationtriagetraceevent",
            name="result_digest",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddField(
            model_name="investigationtriagetraceevent",
            name="returned_doc_ids",
            field=models.JSONField(blank=True, default=list),
        ),
    ]
