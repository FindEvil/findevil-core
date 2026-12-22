# Add is_machine_account to CaseUser (username ending with $ = computer account)

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0030_add_caseuser"),
    ]

    operations = [
        migrations.AddField(
            model_name="caseuser",
            name="is_machine_account",
            field=models.BooleanField(
                default=False,
                help_text="True when username ends with $ (Windows/AD computer account).",
            ),
        ),
    ]
