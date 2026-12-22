# Merge the two 0077 leaves: Velociraptor integration and SentinelOne activities HWM.

from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("processor", "0077_organization_velociraptor_integration"),
        ("processor", "0077_sentinelone_activities_high_water_mark"),
    ]

    operations = []
