"""
Management command: reset EVTX Elasticsearch indexes to evtx-v2 (test/dev).

Deletes legacy physical index ``evtx`` and recreates ``evtx-v2`` with the current
mapping. No reindex — re-parse evidence after reset.

See spec/spec-architecture-evtx-production-pipeline.md Section 11.
"""

from __future__ import annotations

import logging

from django.core.management.base import BaseCommand

from processor.parsers.evtx.evtx import INDEX_ALIAS, INDEX_LEGACY_V1, INDEX_PHYSICAL_V2, EVTXParser

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = (
        "Reset EVTX Elasticsearch indexes: delete legacy evtx, recreate evtx-v2, "
        "point alias evtx at evtx-v2. Re-parse evidence after reset."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Print planned actions without executing deletes or creates.",
        )
        parser.add_argument(
            "--reset",
            action="store_true",
            help="Delete evtx-v2 as well and recreate from scratch (default behavior).",
        )
        parser.add_argument(
            "--reindex",
            action="store_true",
            help="Copy legacy evtx physical index into evtx-v2 before alias swap (optional).",
        )
        parser.add_argument(
            "--keep-legacy",
            action="store_true",
            help="Do not delete the legacy physical evtx index.",
        )

    def handle(self, *args, **options):
        dry_run: bool = options["dry_run"]
        do_reindex: bool = options["reindex"]
        keep_legacy: bool = options["keep_legacy"]
        force_recreate: bool = options["reset"] or not do_reindex

        evtx = EVTXParser()
        es = evtx.es

        legacy_exists = es.indices.exists(index=INDEX_LEGACY_V1)
        v2_exists = es.indices.exists(index=INDEX_PHYSICAL_V2)
        alias_indices: list[str] = []
        if es.indices.exists_alias(name=INDEX_ALIAS):
            alias_indices = list(es.indices.get_alias(name=INDEX_ALIAS).keys())

        self.stdout.write(f"Legacy index '{INDEX_LEGACY_V1}' exists: {legacy_exists}")
        self.stdout.write(f"Physical index '{INDEX_PHYSICAL_V2}' exists: {v2_exists}")
        self.stdout.write(f"Alias '{INDEX_ALIAS}' on: {alias_indices or '(none)'}")

        if dry_run:
            self.stdout.write(self.style.WARNING("Dry run — no changes applied."))
            return

        if alias_indices:
            actions = [{"remove": {"index": idx, "alias": INDEX_ALIAS}} for idx in alias_indices]
            es.indices.update_aliases(body={"actions": actions})
            self.stdout.write(f"Removed alias '{INDEX_ALIAS}' from {alias_indices}")

        if legacy_exists and not keep_legacy and INDEX_LEGACY_V1 != INDEX_PHYSICAL_V2:
            es.indices.delete(index=INDEX_LEGACY_V1)
            self.stdout.write(self.style.WARNING(f"Deleted legacy index '{INDEX_LEGACY_V1}'"))

        if v2_exists and force_recreate:
            es.indices.delete(index=INDEX_PHYSICAL_V2)
            self.stdout.write(
                self.style.WARNING(f"Deleted index '{INDEX_PHYSICAL_V2}' for recreate")
            )

        if not es.indices.exists(index=INDEX_PHYSICAL_V2):
            mapping = evtx.get_index_mapping()
            es.indices.create(index=INDEX_PHYSICAL_V2, body=mapping)
            self.stdout.write(self.style.SUCCESS(f"Created index '{INDEX_PHYSICAL_V2}'"))

        if (
            do_reindex
            and legacy_exists
            and INDEX_LEGACY_V1 != INDEX_PHYSICAL_V2
            and es.indices.exists(index=INDEX_LEGACY_V1)
        ):
            self.stdout.write(f"Reindexing {INDEX_LEGACY_V1} -> {INDEX_PHYSICAL_V2} ...")
            es.reindex(
                body={
                    "source": {"index": INDEX_LEGACY_V1},
                    "dest": {"index": INDEX_PHYSICAL_V2},
                },
                wait_for_completion=True,
                request_timeout=3600,
            )
            self.stdout.write(self.style.SUCCESS("Reindex completed."))

        es.indices.update_aliases(
            body={"actions": [{"add": {"index": INDEX_PHYSICAL_V2, "alias": INDEX_ALIAS}}]}
        )
        self.stdout.write(
            self.style.SUCCESS(f"Alias '{INDEX_ALIAS}' now points to '{INDEX_PHYSICAL_V2}'")
        )
        self.stdout.write("Re-upload or re-parse EVTX evidence to populate the fresh index.")
        self.stdout.write(self.style.SUCCESS("EVTX index reset complete."))
