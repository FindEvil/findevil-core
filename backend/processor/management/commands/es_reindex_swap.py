"""Reindex a physical Elasticsearch index and atomically swap its read alias (#667)."""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from processor.es_case_lifecycle import (
    copy_index_mapping,
    count_documents,
    default_reindex_dest_name,
    get_es_client,
    reindex_with_wait,
    resolve_concrete_indices,
    swap_alias_atomically,
)
from processor.parsers.evtx.evtx import INDEX_ALIAS as EVTX_ALIAS
from processor.parsers.evtx.evtx import INDEX_PHYSICAL_V2 as EVTX_PHYSICAL_V2


class Command(BaseCommand):
    help = (
        "Copy a physical index into a new index (same mapping), verify document counts, "
        "atomically swap a read/write alias, and retain the old physical index. "
        "Dry-run by default; pass --confirm to execute. Does not auto-delete the old index."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--alias",
            default=EVTX_ALIAS,
            help=f"Alias to repoint after reindex (default: {EVTX_ALIAS}).",
        )
        parser.add_argument(
            "--source-index",
            default=EVTX_PHYSICAL_V2,
            help=f"Physical source index (default: {EVTX_PHYSICAL_V2}).",
        )
        parser.add_argument(
            "--dest-index",
            default="",
            help="Destination physical index (default: <source>-reindex-<timestamp>).",
        )
        parser.add_argument(
            "--confirm",
            action="store_true",
            help="Execute reindex and alias swap (default: dry-run).",
        )

    def handle(self, *args, **options):
        alias = (options["alias"] or "").strip()
        source_index = (options["source_index"] or "").strip()
        dest_index = (options["dest_index"] or "").strip() or default_reindex_dest_name(
            source_index
        )
        confirm: bool = options["confirm"]

        if not alias or not source_index:
            raise CommandError("--alias and --source-index are required")

        es = get_es_client()
        resolved = resolve_concrete_indices(es, source_index)
        if not resolved or source_index not in resolved:
            if not es.indices.exists(index=source_index):
                raise CommandError(f"Source index {source_index!r} does not exist")
        source_count = count_documents(es, source_index)
        if source_count < 0:
            raise CommandError(f"Could not count documents in {source_index}")

        if not confirm:
            self.stdout.write(self.style.WARNING("Dry run — no changes will be made."))
            self.stdout.write(
                f"Would reindex {source_index} ({source_count} docs) → {dest_index}, "
                f"then point alias {alias} at {dest_index}."
            )
            self.stdout.write(f"Old index {source_index} would be kept (no auto-delete).")
            return

        if es.indices.exists(index=dest_index):
            raise CommandError(f"Destination index {dest_index!r} already exists")

        copy_index_mapping(es, source_index, dest_index)
        reindex_with_wait(es, source_index=source_index, dest_index=dest_index)
        es.indices.refresh(index=dest_index)
        dest_count = count_documents(es, dest_index)
        if dest_count != source_count:
            raise CommandError(
                f"Count mismatch after reindex: source={source_count} dest={dest_count}"
            )
        swap_alias_atomically(es, alias=alias, new_index=dest_index, old_index=source_index)
        self.stdout.write(
            self.style.SUCCESS(
                f"Alias {alias!r} → {dest_index!r}; retained previous physical {source_index!r}"
            )
        )
