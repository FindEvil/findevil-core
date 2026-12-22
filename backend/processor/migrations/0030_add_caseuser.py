# Generated manually for Users Tab / CaseUser

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0029_system_vpn_config_and_network_profiles"),
    ]

    operations = [
        migrations.CreateModel(
            name="CaseUser",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("username", models.CharField(max_length=255)),
                ("first_seen", models.DateTimeField(blank=True, null=True)),
                ("last_seen", models.DateTimeField(blank=True, null=True)),
                ("system_names", models.JSONField(blank=True, default=list)),
                ("artifact_sources", models.JSONField(blank=True, default=list)),
                (
                    "case",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="case_users",
                        to="processor.case",
                    ),
                ),
            ],
        ),
        migrations.AddConstraint(
            model_name="caseuser",
            constraint=models.UniqueConstraint(
                fields=("case", "username"), name="unique_case_username"
            ),
        ),
    ]
