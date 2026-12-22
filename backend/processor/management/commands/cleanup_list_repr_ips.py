"""Rewrite System IP fields that were stored as Python list repr.

SentinelOne ingest used to persist ``str(list)`` for ``inet``, which left
``ip_addresses`` values like ``['172.16.5.10']``. This command expands those
entries into IP strings. It logs counts only — never hostnames, addresses,
or API tokens.

Usage:
    python manage.py cleanup_list_repr_ips
    python manage.py cleanup_list_repr_ips --dry-run
    python manage.py cleanup_list_repr_ips --organization-id 1
"""

from __future__ import annotations

from django.core.management.base import BaseCommand

from processor.edr_connectors.edr_ip_facts import cleanup_system_network_fields
from processor.models import System


class Command(BaseCommand):
    help = "Expand ip_addresses entries stored as Python list repr into IP strings."

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization-id",
            type=int,
            help="Limit cleanup to one organization.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Count rows that would change without writing.",
        )

    def handle(self, *args, **options):
        organization_id = options.get("organization_id")
        dry_run = bool(options.get("dry_run"))
        systems = System.objects.all().order_by("id")
        if organization_id is not None:
            systems = systems.filter(organization_id=organization_id)

        updated = 0
        for system in systems.iterator():
            updates = cleanup_system_network_fields(system)
            if not updates:
                continue
            updated += 1
            if dry_run:
                continue
            for field, value in updates.items():
                setattr(system, field, value)
            system.save(update_fields=list(updates.keys()))

        verb = "Would update" if dry_run else "Updated"
        self.stdout.write(self.style.SUCCESS(f"{verb} {updated} system(s)."))
