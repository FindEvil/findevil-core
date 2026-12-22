from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0054_remove_organization_investigation_ai_config"),
    ]

    operations = [
        migrations.AlterField(
            model_name="investigationconversation",
            name="id",
            field=models.CharField(max_length=64, primary_key=True, serialize=False),
        ),
        migrations.AlterField(
            model_name="investigationmessage",
            name="id",
            field=models.CharField(max_length=64, primary_key=True, serialize=False),
        ),
        migrations.AlterField(
            model_name="investigationtraceevent",
            name="id",
            field=models.CharField(max_length=64, primary_key=True, serialize=False),
        ),
    ]
