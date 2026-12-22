"""
Re-encrypt org integration secrets from the SECRET_KEY fallback onto
INTEGRATION_CREDENTIALS_KEY.

The SECRET_KEY-derived Fernet is used only inside this command. Already-migrated
rows (decryptable with the dedicated key) are skipped. Rows that cannot be
decrypted with either key are left untouched and counted as failed.

Reports counts only — never secrets, org names, or ciphertext.

Example::

    python manage.py reencrypt_integration_secrets --dry-run
    python manage.py reencrypt_integration_secrets
"""

from __future__ import annotations

from cryptography.fernet import InvalidToken
from django.core.management.base import BaseCommand, CommandError

from processor.integration_crypto import (
    dedicated_fernet,
    fallback_fernet,
    has_dedicated_credentials_key,
)
from processor.models import (
    OrganizationFalconIntegration,
    OrganizationIntakeBucket,
    OrganizationOsintIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationStorageBackend,
    OrganizationVelociraptorIntegration,
    OrganizationVirusTotalIntegration,
)

# (label, queryset getter, field name)
_TARGETS = (
    (
        "falcon",
        lambda: OrganizationFalconIntegration.objects.all(),
        "client_secret_encrypted",
    ),
    (
        "storage",
        lambda: OrganizationStorageBackend.objects.all(),
        "credentials_encrypted",
    ),
    (
        "intake",
        lambda: OrganizationIntakeBucket.objects.all(),
        "credentials_encrypted",
    ),
    (
        "virustotal",
        lambda: OrganizationVirusTotalIntegration.objects.all(),
        "api_key_encrypted",
    ),
    (
        "osint",
        lambda: OrganizationOsintIntegration.objects.all(),
        "api_key_encrypted",
    ),
    (
        "sentinelone",
        lambda: OrganizationSentinelOneIntegration.objects.all(),
        "api_token_encrypted",
    ),
    (
        "velociraptor",
        lambda: OrganizationVelociraptorIntegration.objects.all(),
        "api_client_yaml_encrypted",
    ),
)


class Command(BaseCommand):
    help = (
        "Re-encrypt integration secrets sealed under the SECRET_KEY fallback "
        "using INTEGRATION_CREDENTIALS_KEY. Safe to re-run."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Count rows that would be migrated; do not write.",
        )

    def handle(self, *args, **options):
        dry_run = bool(options["dry_run"])

        if not has_dedicated_credentials_key():
            raise CommandError(
                "INTEGRATION_CREDENTIALS_KEY is not set. Generate a Fernet key and "
                "set it before running this command."
            )

        new_fernet = dedicated_fernet()
        assert new_fernet is not None
        old_fernet = fallback_fernet()

        totals = {
            "scanned": 0,
            "already_migrated": 0,
            "migrated": 0,
            "failed": 0,
            "empty": 0,
        }
        per_kind: dict[str, dict[str, int]] = {}

        for kind, qs_factory, field in _TARGETS:
            counts = {
                "scanned": 0,
                "already_migrated": 0,
                "migrated": 0,
                "failed": 0,
                "empty": 0,
            }
            for row in qs_factory().iterator():
                counts["scanned"] += 1
                token = (getattr(row, field) or "").strip()
                if not token:
                    counts["empty"] += 1
                    continue

                raw = token.encode("ascii")
                try:
                    new_fernet.decrypt(raw)
                    counts["already_migrated"] += 1
                    continue
                except InvalidToken:
                    pass

                try:
                    plain = old_fernet.decrypt(raw)
                except InvalidToken:
                    counts["failed"] += 1
                    continue

                if dry_run:
                    counts["migrated"] += 1
                    continue

                new_token = new_fernet.encrypt(plain).decode("ascii")
                setattr(row, field, new_token)
                row.save(update_fields=[field])
                counts["migrated"] += 1

            per_kind[kind] = counts
            for key, value in counts.items():
                totals[key] += value

        mode = "dry-run" if dry_run else "apply"
        self.stdout.write(f"reencrypt_integration_secrets mode={mode}")
        for kind, counts in per_kind.items():
            self.stdout.write(
                f"  {kind}: scanned={counts['scanned']} "
                f"already_migrated={counts['already_migrated']} "
                f"migrated={counts['migrated']} "
                f"failed={counts['failed']} "
                f"empty={counts['empty']}"
            )
        self.stdout.write(
            f"  total: scanned={totals['scanned']} "
            f"already_migrated={totals['already_migrated']} "
            f"migrated={totals['migrated']} "
            f"failed={totals['failed']} "
            f"empty={totals['empty']}"
        )
