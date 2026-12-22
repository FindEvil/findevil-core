# Evolve OrganizationUser → OrganizationIdentity (SID-first identity roster).

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0048_detection_autorun_v1"),
    ]

    operations = [
        migrations.RenameModel(
            old_name="OrganizationUser",
            new_name="OrganizationIdentity",
        ),
        migrations.RemoveConstraint(
            model_name="organizationidentity",
            name="unique_organization_username",
        ),
        migrations.RenameField(
            model_name="organizationidentity",
            old_name="username",
            new_name="display_name",
        ),
        migrations.AlterField(
            model_name="organizationidentity",
            name="organization",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE,
                related_name="organization_identities",
                to="processor.organization",
            ),
        ),
        migrations.AlterField(
            model_name="organizationidentity",
            name="username_variants",
            field=models.JSONField(
                blank=True,
                default=list,
                help_text="Raw actor.user.name / UsernameHint values merged into this identity.",
            ),
        ),
        migrations.AlterField(
            model_name="organizationidentity",
            name="is_machine_account",
            field=models.BooleanField(
                default=False,
                help_text="True when display_name ends with $ (Windows/AD computer account).",
            ),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="sid",
            field=models.CharField(blank=True, db_index=True, max_length=255, null=True),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="account_type",
            field=models.CharField(
                choices=[
                    ("local", "Local"),
                    ("domain", "Domain"),
                    ("machine", "Machine"),
                    ("unknown", "Unknown"),
                ],
                default="unknown",
                max_length=16,
            ),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="profile_paths",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="observed_groups",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="observed_privileges",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddField(
            model_name="organizationidentity",
            name="rdp_destinations",
            field=models.JSONField(blank=True, default=list),
        ),
        migrations.AddConstraint(
            model_name="organizationidentity",
            constraint=models.UniqueConstraint(
                fields=("organization", "display_name"),
                name="unique_organization_display_name",
            ),
        ),
        # Partial unique: one row per (organization, sid) when sid is present.
        # SeparateDatabaseAndState keeps SQLite/Postgres DDL explicit and durable.
        migrations.SeparateDatabaseAndState(
            state_operations=[
                migrations.AddConstraint(
                    model_name="organizationidentity",
                    constraint=models.UniqueConstraint(
                        condition=models.Q(("sid__isnull", False)),
                        fields=("organization", "sid"),
                        name="unique_organization_sid",
                    ),
                ),
            ],
            database_operations=[
                migrations.RunSQL(
                    sql=(
                        "CREATE UNIQUE INDEX IF NOT EXISTS unique_organization_sid "
                        "ON processor_organizationidentity (organization_id, sid) "
                        "WHERE sid IS NOT NULL"
                    ),
                    reverse_sql="DROP INDEX IF EXISTS unique_organization_sid",
                ),
            ],
        ),
    ]
