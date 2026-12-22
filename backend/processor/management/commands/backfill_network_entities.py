#!/usr/bin/env python3
"""
Management command to backfill network entity data for existing systems.

This command runs network entity discovery on all systems that have
extracted system information but don't have network entity data yet.
"""

import logging

from django.core.management.base import BaseCommand

from processor.models import System
from processor.network_entity_discovery import NetworkEntityDiscovery

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Backfill network entity data for existing systems"

    def add_arguments(self, parser):
        parser.add_argument(
            "--case-id",
            type=int,
            help="Process only systems from a specific case",
        )
        parser.add_argument(
            "--system-id",
            type=int,
            help="Process only a specific system",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            help="Force re-discovery even if entities already exist",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Show what would be processed without making changes",
        )

    def handle(self, *args, **options):
        case_id = options.get("organization_id")
        system_id = options.get("system_id")
        force = options.get("force", False)
        dry_run = options.get("dry_run", False)

        if dry_run:
            self.stdout.write(self.style.WARNING("DRY RUN MODE - No changes will be made"))

        # Build query for systems to process
        systems_query = System.objects.filter(system_info_extracted=True)

        if case_id:
            systems_query = systems_query.filter(organization_id=case_id)
            self.stdout.write(f"Processing systems from organization {case_id}")
        elif system_id:
            systems_query = systems_query.filter(id=system_id)
            self.stdout.write(f"Processing system {system_id}")
        else:
            self.stdout.write("Processing all systems with extracted info")

        # Filter out systems that already have network entities (unless force is used)
        if not force:
            systems_query = systems_query.filter(discovered_network_entities__isnull=True).union(
                systems_query.filter(discovered_network_entities=[])
            )

        systems = list(systems_query)

        if not systems:
            self.stdout.write(self.style.SUCCESS("No systems found to process"))
            return

        self.stdout.write(f"Found {len(systems)} systems to process")

        if dry_run:
            for system in systems:
                self.stdout.write(f"  - {system.name} (Organization: {system.organization.name})")
            return

        # Process systems
        discovery = NetworkEntityDiscovery()
        processed_count = 0
        error_count = 0

        for system in systems:
            try:
                self.stdout.write(f"Processing system: {system.name} (ID: {system.id})")

                # Update network entities
                discovery.update_system_network_entities(system)

                # Get updated entity count
                entity_count = len(system.discovered_network_entities or [])
                self.stdout.write(
                    self.style.SUCCESS(f"  ✓ Discovered {entity_count} network entities")
                )

                processed_count += 1

            except Exception as e:
                self.stdout.write(self.style.ERROR(f"  ✗ Error processing {system.name}: {e}"))
                error_count += 1
                logger.error(f"Error processing system {system.id}: {e}")

        # Summary
        self.stdout.write("\n" + "=" * 50)
        self.stdout.write("Processing complete:")
        self.stdout.write(f"  - Systems processed: {processed_count}")
        self.stdout.write(f"  - Errors: {error_count}")

        if error_count > 0:
            self.stdout.write(
                self.style.WARNING(f"Warning: {error_count} systems had errors during processing")
            )
        else:
            self.stdout.write(self.style.SUCCESS("All systems processed successfully!"))
