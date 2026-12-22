from django.db import migrations


def backfill_profiles(apps, schema_editor):
    """Idempotent: safe if 0033 RunPython already ran (e.g. after fresh install)."""
    User = apps.get_model("auth", "User")
    UserProfile = apps.get_model("processor", "UserProfile")
    for user in User.objects.all():
        UserProfile.objects.get_or_create(user_id=user.pk)


def noop_reverse(apps, schema_editor):
    pass


class Migration(migrations.Migration):
    dependencies = [
        # Runs after avatar column exists (0035 fixes DBs where 0033 was only faked).
        ("processor", "0035_userprofile_avatar_column"),
    ]

    operations = [
        migrations.RunPython(backfill_profiles, noop_reverse),
    ]
