# Merge parallel 0097 leaves from #538 (md5) and main (BEC connectors).

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0097_bec_cloud_connectors"),
        ("processor", "0097_compressedfile_md5"),
    ]

    operations = []
