# Merge duplicate 0098 leaves (BEC/md5 merge and Veeam backup provenance).

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        (
            "processor",
            "0098_merge_bec_cloud_connectors_and_compressedfile_md5",
        ),
        ("processor", "0098_veeam_backup_provenance"),
    ]

    operations = []
