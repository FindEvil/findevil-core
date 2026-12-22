from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0053_investigation_ai_token_usage"),
    ]

    operations = [
        migrations.DeleteModel(
            name="OrganizationInvestigationAiConfig",
        ),
    ]
