# Merge the two 0071 leaves: first-run gate and triage model calls.

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0071_first_run_gate"),
        ("processor", "0071_investigation_triage_model_call"),
    ]

    operations = []
