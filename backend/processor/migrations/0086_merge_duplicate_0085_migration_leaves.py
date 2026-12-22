# Merge duplicate 0085 leaves that both join the same 0084 pair.

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0085_merge_20261215_0255"),
        (
            "processor",
            "0085_merge_collection_translation_seam_and_diskimagefilelisting",
        ),
    ]

    operations = []
