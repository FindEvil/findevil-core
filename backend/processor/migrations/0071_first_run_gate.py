from django.db import migrations, models


def seed_first_run_gate(apps, schema_editor):
    """Close setup on databases that already have an account (pilot)."""
    gate = apps.get_model("processor", "FirstRunGate")
    user = apps.get_model("auth", "User")
    gate.objects.update_or_create(pk=1, defaults={"consumed": user.objects.exists()})


def unseed_first_run_gate(apps, schema_editor):
    gate = apps.get_model("processor", "FirstRunGate")
    gate.objects.filter(pk=1).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0070_detectionrun_processed_file_optional"),
        ("auth", "0012_alter_user_first_name_max_length"),
    ]

    operations = [
        migrations.CreateModel(
            name="FirstRunGate",
            fields=[
                (
                    "id",
                    models.PositiveSmallIntegerField(default=1, primary_key=True, serialize=False),
                ),
                ("consumed", models.BooleanField(default=False)),
            ],
            options={
                "verbose_name": "First-run gate",
            },
        ),
        migrations.RunPython(seed_first_run_gate, unseed_first_run_gate),
    ]
