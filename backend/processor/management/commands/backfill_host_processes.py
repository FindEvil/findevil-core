"""Backfill rolled-up HostProcess rows from Elasticsearch into Postgres."""

from __future__ import annotations

import time

from django.core.management.base import BaseCommand

from processor.host_processes import sync_host_processes
from processor.models import System


class Command(BaseCommand):
    help = "Sync HostProcess inventory rows from Elasticsearch into Postgres."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--org-id", type=int, default=None, help="Limit to one organization ID."
        )
        parser.add_argument("--system-id", type=int, default=None, help="Limit to one system ID.")

    def handle(self, *args, **options) -> None:
        qs = System.objects.select_related("organization").order_by("id")
        if options.get("system_id") is not None:
            qs = qs.filter(id=options["system_id"])
        elif options.get("org_id") is not None:
            qs = qs.filter(organization_id=options["org_id"])

        systems = list(qs)
        if not systems:
            self.stdout.write(self.style.WARNING("No matching systems found."))
            return

        total_synced = 0
        for system in systems:
            t0 = time.monotonic()
            result = sync_host_processes(system)
            elapsed = time.monotonic() - t0
            total_synced += result["synced"]
            self.stdout.write(
                f"system={system.id} ({system.name}) org={system.organization_id}: "
                f"synced={result['synced']} created={result['created']} "
                f"updated={result['updated']} deleted={result['deleted']} ({elapsed:.2f}s)"
            )
        self.stdout.write(
            self.style.SUCCESS(f"Done. Total HostProcess rows synced: {total_synced}")
        )
