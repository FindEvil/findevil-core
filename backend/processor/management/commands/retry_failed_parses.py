"""Re-queue failed or stale ProcessedFile parse tasks for a system."""

import argparse

from django.core.management.base import BaseCommand, CommandError

from processor.acquisition_parse_summary import (
    _is_stale_incomplete,
    reconcile_parsing_state_for_system,
)
from processor.models import ProcessedFile, System
from processor.tasks import enqueue_parser_for_processed_file


class Command(BaseCommand):
    help = "Re-queue FAILED (and optionally stale PARSING / COMPLETED) ProcessedFile parse tasks."

    def add_arguments(self, parser):
        parser.add_argument(
            "--system-id",
            type=int,
            required=True,
            help="System.id to retry parse tasks for.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="List rows that would be re-queued without dispatching.",
        )
        parser.add_argument(
            "--include-stale-parsing",
            action=argparse.BooleanOptionalAction,
            default=True,
            help="Reconcile stale PARSING rows before retry (default: true).",
        )
        parser.add_argument(
            "--include-completed",
            action="store_true",
            default=False,
            help="Re-queue COMPLETED rows (default: false).",
        )
        parser.add_argument(
            "--purge-indexed-docs",
            action="store_true",
            help=(
                "Before re-queueing, remove Elasticsearch documents for each target "
                "artifact/parser (scoped to this system). Dry-run unless --confirm-purge."
            ),
        )
        parser.add_argument(
            "--confirm-purge",
            action="store_true",
            help="Actually delete Elasticsearch documents when --purge-indexed-docs is set.",
        )

    def handle(self, *args, **options):
        system_id = options["system_id"]
        dry_run = options["dry_run"]
        include_stale_parsing = options["include_stale_parsing"]
        include_completed = options["include_completed"]
        purge_indexed = options["purge_indexed_docs"]
        confirm_purge = options["confirm_purge"]

        try:
            system = System.objects.get(id=system_id)
        except System.DoesNotExist as exc:
            raise CommandError(f"System {system_id} not found") from exc

        if include_stale_parsing:
            reconcile_parsing_state_for_system(system_id)

        re_queued = 0
        skipped_completed = 0
        skipped_parsing_active = 0
        purged_files = 0

        if purge_indexed and not include_completed:
            self.stdout.write(
                self.style.WARNING(
                    "--purge-indexed-docs is intended with --include-completed when "
                    "re-parsing already-indexed evidence."
                )
            )

        for processed_file in ProcessedFile.objects.filter(system_id=system_id).order_by("id"):
            status = processed_file.status
            if status in ("PARSING", "PENDING"):
                is_active = (
                    status == "PENDING"
                    or processed_file.started_at is None
                    or not _is_stale_incomplete(processed_file)
                )
                if is_active:
                    skipped_parsing_active += 1
                continue
            if status == "COMPLETED":
                if not include_completed:
                    skipped_completed += 1
                    continue
            elif status != "FAILED":
                continue

            if purge_indexed and processed_file.parser_name:
                from processor.elasticsearch_client import elasticsearch_client_from_settings
                from processor.es_reparse import case_name_for_system, purge_system_parser_documents
                from processor.identity_artifacts import get_system_name_for_es

                es = elasticsearch_client_from_settings()
                case_name = case_name_for_system(system)
                system_name = get_system_name_for_es(system)
                purge_dry = not confirm_purge
                counts = purge_system_parser_documents(
                    es,
                    case_name=case_name,
                    system_name=system_name,
                    parser_name=processed_file.parser_name,
                    dry_run=purge_dry,
                )
                total = sum(counts.values())
                action = "would purge" if purge_dry else "purged"
                self.stdout.write(
                    f"  {action} {total} ES docs for parser={processed_file.parser_name!r} "
                    f"({counts})"
                )
                if total:
                    purged_files += 1

            if dry_run:
                self.stdout.write(
                    f"  would re-queue: id={processed_file.id} "
                    f"{processed_file.file_name} ({status})"
                )
                re_queued += 1
                continue

            enqueue_parser_for_processed_file(processed_file)
            re_queued += 1

        self.stdout.write(
            f"System {system.id} ({system.name}): "
            f"re-queued={re_queued} "
            f"skipped_completed={skipped_completed} "
            f"skipped_parsing_active={skipped_parsing_active} "
            f"purge_passes={purged_files}"
        )
