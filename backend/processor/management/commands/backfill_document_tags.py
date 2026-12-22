#!/usr/bin/env python3
"""
Ensure ``tags`` is mapped and re-index analyst tags already stored in ``_source``.

EVTX (and other ``dynamic: false`` indices) used to accept ``search_update`` tag
patches into ``_source`` without indexing them — the UI badge appeared, but tag
filters only matched indices like MFT where ``tags`` was dynamically mapped.

Example::

    python manage.py backfill_document_tags --indices evtx-v2 --dry-run
    python manage.py backfill_document_tags --indices evtx-v2
    python manage.py backfill_document_tags --host http://elasticsearch:9200
"""

from __future__ import annotations

import logging

from django.core.management.base import BaseCommand
from elasticsearch.helpers import bulk, scan

from processor.elasticsearch_client import create_elasticsearch_client
from processor.search_proxy import ensure_document_tags_mapping

logger = logging.getLogger(__name__)

DEFAULT_INDICES = (
    "evtx",
    "evtx-v2",
)


class Command(BaseCommand):
    help = (
        "Map tags as keyword (when missing) and rewrite docs that already have "
        "tags in _source so tag filters can find them."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--host",
            default="http://localhost:9200",
            help="Elasticsearch base URL (default: http://localhost:9200)",
        )
        parser.add_argument(
            "--indices",
            default=",".join(DEFAULT_INDICES),
            help="Comma-separated index names (default: evtx,evtx-v2).",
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
            help="Count documents with tags in _source; do not write.",
        )

    def handle(self, *args, **options):
        host = options["host"]
        indices = [i.strip() for i in options["indices"].split(",") if i.strip()]
        chunk_size = options["chunk_size"]
        dry_run = options["dry_run"]

        es = create_elasticsearch_client([host], request_timeout=120)

        for index in indices:
            if not es.indices.exists(index=index):
                self.stdout.write(self.style.WARNING(f"skip missing index={index}"))
                continue
            ensure_document_tags_mapping(es, index)
            self.stdout.write(f"ensured tags mapping index={index}")

        def actions():
            for hit in scan(
                es,
                index=",".join(indices),
                query={"query": {"match_all": {}}},
                scroll="5m",
                size=chunk_size,
                _source=["tags"],
            ):
                src = hit.get("_source") or {}
                tags = src.get("tags")
                if not tags:
                    continue
                if not isinstance(tags, list):
                    tags = [tags]
                tags = [str(t) for t in tags if t is not None and str(t).strip()]
                if not tags:
                    continue
                yield {
                    "_op_type": "update",
                    "_index": hit["_index"],
                    "_id": hit["_id"],
                    "doc": {"tags": tags},
                    # Force reindex even when _source value is unchanged.
                    "detect_noop": False,
                }

        if dry_run:
            n = 0
            for _ in actions():
                n += 1
            self.stdout.write(self.style.SUCCESS(f"dry-run would update {n} docs"))
            return

        ok, errors = bulk(es, actions(), chunk_size=chunk_size, raise_on_error=False)
        if errors:
            self.stdout.write(self.style.WARNING(f"updated={ok} errors={len(errors)}"))
            for err in errors[:5]:
                self.stdout.write(str(err)[:300])
        else:
            self.stdout.write(self.style.SUCCESS(f"updated={ok}"))
