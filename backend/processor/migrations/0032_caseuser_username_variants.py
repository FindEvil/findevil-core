# Add username_variants to CaseUser (raw forms merged into canonical user)

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0031_caseuser_is_machine_account"),
    ]

    operations = [
        migrations.AddField(
            model_name="caseuser",
            name="username_variants",
            field=models.JSONField(
                blank=True,
                default=list,
                help_text="Raw actor.user.name values merged into this canonical user (e.g. contoso.local\\user, contoso\\user).",
            ),
        ),
    ]
