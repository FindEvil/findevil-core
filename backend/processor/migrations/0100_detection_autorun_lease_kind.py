# Per-kind detection autorun leases (EVTX classic vs non-EVTX post-parse).

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0099_merge_duplicate_0098_migration_leaves"),
    ]

    operations = [
        migrations.AddField(
            model_name="detectionautorunlease",
            name="autorun_kind",
            field=models.CharField(default="evtx_post_parse", max_length=32),
        ),
        migrations.RemoveConstraint(
            model_name="detectionautorunlease",
            name="uniq_detection_autorun_lease_org_system",
        ),
        migrations.AddConstraint(
            model_name="detectionautorunlease",
            constraint=models.UniqueConstraint(
                fields=("organization", "system", "autorun_kind"),
                name="uniq_detection_autorun_lease_org_system_kind",
            ),
        ),
    ]
