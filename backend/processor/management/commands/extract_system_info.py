#!/usr/bin/env python3
"""
Management command to extract system information from existing triage packages
or backfill domain, workgroup, and OS architecture from parsed Elasticsearch
registry documents.

Usage:
    python manage.py extract_system_info --system-id 1
    python manage.py extract_system_info --organization-id 12 --from-es --force
    python manage.py extract_system_info --all
    python manage.py extract_system_info --case-name "Contoso"
"""

import logging
import os

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from processor.hostname_history import merge_hostname_history_entries
from processor.models import System
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.registry_info_parser import backfill_system_info_from_es
from processor.system_info_extractor import SystemInfoExtractor

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Extract system information from existing triage packages or parsed ES registry docs"

    def add_arguments(self, parser):
        parser.add_argument("--system-id", type=int, help="Extract info for specific system ID")
        parser.add_argument(
            "--organization-id",
            type=int,
            help="Extract info for all systems in a specific organization ID",
        )
        parser.add_argument(
            "--all",
            action="store_true",
            help="Extract info for all systems that haven't been processed",
        )
        parser.add_argument(
            "--case-name", type=str, help="Extract info for all systems in a specific org name"
        )
        parser.add_argument(
            "--force", action="store_true", help="Force re-extraction even if already extracted"
        )
        parser.add_argument(
            "--from-es",
            action="store_true",
            help="Backfill domain, workgroup, and OS architecture from parsed registry* ES docs",
        )

    def handle(self, *args, **options):
        systems = []

        if options["system_id"]:
            try:
                system = System.objects.select_related("organization").get(id=options["system_id"])
                systems = [system]
            except System.DoesNotExist:
                raise CommandError(f"System with ID {options['system_id']} does not exist")

        elif options["organization_id"]:
            qs = System.objects.select_related("organization").filter(
                organization_id=options["organization_id"]
            )
            if not options["force"] and not options["from_es"]:
                qs = qs.filter(system_info_extracted=False)
            systems = list(qs)

        elif options["all"]:
            qs = System.objects.select_related("organization").all()
            if not options["force"] and not options["from_es"]:
                qs = qs.filter(system_info_extracted=False)
            systems = list(qs)

        elif options["case_name"]:
            qs = System.objects.select_related("organization").filter(
                organization__name=options["case_name"]
            )
            if not options["force"] and not options["from_es"]:
                qs = qs.filter(system_info_extracted=False)
            systems = list(qs)

        else:
            raise CommandError(
                "You must specify --system-id, --organization-id, --all, or --case-name"
            )

        if not systems:
            self.stdout.write(self.style.WARNING("No systems found matching criteria"))
            return

        self.stdout.write(f"Found {len(systems)} system(s) to process")

        if options["from_es"]:
            es = elasticsearch_client_from_settings()
            updated = 0
            skipped = 0
            for system in systems:
                try:
                    result = backfill_system_info_from_es(system, es)
                    if result.get("updated"):
                        updated += 1
                        self.stdout.write(
                            self.style.SUCCESS(
                                f"Backfilled {system.name} (ID {system.id}): "
                                f"domain={result.get('domain')!r}, "
                                f"workgroup={result.get('workgroup')!r}, "
                                f"joined={result.get('is_domain_joined')}, "
                                f"os_arch={result.get('os_arch')!r}, "
                                f"hostname_history={result.get('hostname_history_count', 0)}"
                            )
                        )
                    else:
                        skipped += 1
                        self.stdout.write(
                            self.style.WARNING(
                                f"Skipped {system.name} (ID {system.id}): {result.get('reason')}"
                            )
                        )
                except Exception as exc:
                    skipped += 1
                    self.stdout.write(
                        self.style.ERROR(f"Error backfilling {system.name} (ID {system.id}): {exc}")
                    )
            self.stdout.write(
                self.style.SUCCESS(f"ES backfill complete: {updated} updated, {skipped} skipped")
            )
            return

        success_count = 0
        error_count = 0

        for system in systems:
            try:
                self.stdout.write(f"Processing system: {system.name} (ID: {system.id})")

                # Get the raw folder path
                raw_folder = os.path.join(
                    settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path, "raw"
                )

                if not os.path.exists(raw_folder):
                    self.stdout.write(self.style.ERROR(f"Raw folder not found: {raw_folder}"))
                    error_count += 1
                    continue

                # Extract system information
                extractor = SystemInfoExtractor(raw_folder)
                system_info = extractor.extract_info()

                # Update system with extracted info
                system.hostname = system_info.get("hostname", system.name)
                system.hostname_history = merge_hostname_history_entries(
                    system.hostname_history,
                    system_info.get("hostname_history", []),
                )
                system.os_version = system_info.get("os_version", "")
                system.os_display_name = system_info.get("os_display_name", "")
                system.ip_addresses = system_info.get("ip_addresses", [])
                system.network_interfaces = system_info.get("network_interfaces", [])
                system.domain = system_info.get("domain", "")
                system.domain_info = system_info.get("domain_info", {})
                system.system_metadata = system_info.get("metadata", {})
                system.vpn_config = system_info.get("vpn_config", {})
                system.network_profiles = system_info.get("network_profiles", [])
                system.system_info_extracted = True
                system.system_info_source = "registry"

                # Update legacy os field based on extracted OS information
                os_display_name = system_info.get("os_display_name", "")
                if os_display_name:
                    if "windows" in os_display_name.lower():
                        system.os = "Windows"
                    elif "mac" in os_display_name.lower() or "darwin" in os_display_name.lower():
                        system.os = "macOS"
                    elif "linux" in os_display_name.lower():
                        system.os = "Linux"

                # Keep first IP in legacy field for backward compatibility
                if system.ip_addresses:
                    system.ip_address = system.ip_addresses[0]

                system.save()

                self.stdout.write(
                    self.style.SUCCESS(
                        f"Successfully extracted info for {system.name}: "
                        f"hostname={system.hostname}, "
                        f"os={system.os_display_name}, "
                        f"ips={len(system.ip_addresses)}"
                    )
                )
                success_count += 1

            except Exception as e:
                self.stdout.write(self.style.ERROR(f"Error processing {system.name}: {e}"))
                error_count += 1

        self.stdout.write(
            self.style.SUCCESS(f"Completed: {success_count} successful, {error_count} errors")
        )
