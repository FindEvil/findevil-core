# Merge the two 0084 leaves: collection translation seam and disk-image file listing.

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0084_collection_translation_seam"),
        ("processor", "0084_diskimagefilelisting"),
    ]

    operations = []
