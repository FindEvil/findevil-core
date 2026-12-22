#!/usr/bin/env python3
"""
Backfill the `search_blob` field for documents indexed before Splunk-like search was added.

Uses Elasticsearch scan + bulk update. Recomputes `search_blob` from each document's `_source`
via `processor.parsers.search_blob.build_search_blob`.

Run after deploying mapping updates so existing case data becomes searchable via classic search.

When an index uses `dynamic: false` and `search_blob` was stored in `_source` but never mapped,
use `--force` so every document is rewritten and the field is actually indexed.

Example::

    python manage.py backfill_search_blob --dry-run
    python manage.py backfill_search_blob --indices evtx-v2 --force
    python manage.py backfill_search_blob
"""

from __future__ import annotations

import logging

from django.core.management.base import BaseCommand
from elasticsearch.helpers import bulk, scan

from processor.elasticsearch_client import create_elasticsearch_client
from processor.parsers.search_blob import build_search_blob

logger = logging.getLogger(__name__)

from processor.es_indices import CASE_ARTIFACT_ES_INDICES

DEFAULT_CASE_INDICES = CASE_ARTIFACT_ES_INDICES


class Command(BaseCommand):
    help = (
        "Backfill search_blob on existing Elasticsearch documents for Splunk-like classic search."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--host",
            default="http://localhost:9200",
            help="Elasticsearch base URL (default: http://localhost:9200)",
        )
        parser.add_argument(
            "--indices",
            default=",".join(DEFAULT_CASE_INDICES),
            help="Comma-separated index names to scan (default: all case artifact indices).",
        )
        parser.add_argument(
            "--chunk-size",
            type=int,
            default=400,
            help="Bulk update chunk size (default: 400).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Count documents only; do not write updates.",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            help=(
                "Rewrite search_blob on every document even when the value is unchanged "
                "(required after adding the field to a dynamic:false mapping)."
            ),
        )

    def handle(self, *args, **options):
        host = options["host"]
        indices = options["indices"]
        chunk_size = options["chunk_size"]
        dry_run = options["dry_run"]
        force = options["force"]

        es = create_elasticsearch_client([host], request_timeout=120)

        def actions():
            for hit in scan(
                es,
                index=indices,
                query={"query": {"match_all": {}}},
                scroll="5m",
                size=chunk_size,
            ):
                src = hit.get("_source") or {}
                if not isinstance(src, dict):
                    continue
                blob = build_search_blob(src)
                if not force and src.get("search_blob") == blob:
                    continue
                yield {
                    "_op_type": "update",
                    "_index": hit["_index"],
                    "_id": hit["_id"],
                    "doc": {"search_blob": blob},
                    # Required after adding search_blob to a dynamic:false mapping:
                    # identical _source values would otherwise noop and never enter the index.
                    "detect_noop": False,
                }

        if dry_run:
            n = 0
            for hit in scan(
                es,
                index=indices,
                query={"query": {"match_all": {}}},
                scroll="5m",
                size=chunk_size,
            ):
                src = hit.get("_source") or {}
                if not isinstance(src, dict):
                    continue
                blob = build_search_blob(src)
                if force or src.get("search_blob") != blob:
                    n += 1
            self.stdout.write(
                self.style.WARNING(
                    f"Dry run: would update {n} documents (indices={indices}, force={force})"
                )
            )
            return

        success, failed = bulk(
            es,
            actions(),
            chunk_size=chunk_size,
            raise_on_error=False,
            request_timeout=120,
        )
        failed_n = len(failed) if failed else 0
        if failed_n:
            for err in failed[:20]:
                logger.error("Bulk failure: %s", err)

        self.stdout.write(
            self.style.SUCCESS(
                f"Backfill search_blob finished: {success} updates, {failed_n} bulk failures "
                f"(indices={indices}, force={force})"
            )
        )
