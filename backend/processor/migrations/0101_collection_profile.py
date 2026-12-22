# Custom organization collection profiles (CP-2 / #903).

import django.db.models.deletion
import django.db.models.functions.text as db_funcs
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0100_detection_autorun_lease_kind"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="CollectionProfile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("name", models.CharField(max_length=128)),
                ("description", models.TextField(blank=True, default="")),
                (
                    "os",
                    models.CharField(
                        choices=[("windows", "Windows"), ("macos", "macOS")],
                        max_length=16,
                    ),
                ),
                ("artifact_ids", models.JSONField(blank=True, default=list)),
                ("custom_paths", models.JSONField(blank=True, default=list)),
                ("archived", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "created_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="collection_profiles_created",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="collection_profiles",
                        to="processor.organization",
                    ),
                ),
                (
                    "updated_by",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="collection_profiles_updated",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
            ],
            options={
                "ordering": ["name", "id"],
            },
        ),
        migrations.AddIndex(
            model_name="collectionprofile",
            index=models.Index(
                fields=["organization", "os", "archived"],
                name="processor_c_organiz_6c0f0d_idx",
            ),
        ),
        migrations.AddConstraint(
            model_name="collectionprofile",
            constraint=models.UniqueConstraint(
                models.F("organization"),
                models.F("os"),
                db_funcs.Lower("name"),
                condition=models.Q(("archived", False)),
                name="uniq_active_collection_profile_name_ci",
            ),
        ),
    ]
