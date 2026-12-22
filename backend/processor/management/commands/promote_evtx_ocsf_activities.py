"""In-place promote legacy class_uid=1008 EVTX Security 4688/4689 & Sysmon events to proper OCSF classes."""

from __future__ import annotations

import os
import time
from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand
from elasticsearch import Elasticsearch, helpers

from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf

PROMOTABLE_SYSMON_CODES = [
    "1",
    "3",
    "5",
    "6",
    "7",
    "8",
    "10",
    "11",
    "12",
    "13",
    "14",
    "15",
    "22",
    "23",
    "25",
    "26",
]
PROMOTABLE_SECURITY_CODES = ["4688", "4689"]

_PROMOTED_FIELDS = (
    "class_uid",
    "type_uid",
    "activity_id",
    "activity_name",
    "category_uid",
    "process",
    "actor",
    "user",
    "file",
    "reg_key",
    "reg_value",
    "src_endpoint",
    "dst_endpoint",
    "connection_info",
    "query",
    "message",
)


def _synthesize_raw_event(source: dict[str, Any]) -> dict[str, Any] | None:
    """Return evtx_raw if present, or synthesize minimal Event dict from unmapped summary."""
    raw = source.get("evtx_raw")
    if isinstance(raw, dict) and raw.get("Event"):
        return raw
    unmapped = source.get("unmapped") if isinstance(source.get("unmapped"), dict) else {}
    ev_sys = unmapped.get("evtx_system") if isinstance(unmapped.get("evtx_system"), dict) else {}
    ev_data = (
        unmapped.get("evtx_event_data") if isinstance(unmapped.get("evtx_event_data"), dict) else {}
    )
    meta = source.get("metadata") if isinstance(source.get("metadata"), dict) else {}
    channel = ev_sys.get("channel") or unmapped.get("channel") or meta.get("log_name")
    event_id = ev_sys.get("event_id") or unmapped.get("event_id") or meta.get("event_code")
    if not channel or event_id is None:
        return None
    sys_time = (
        ev_sys.get("system_time") or meta.get("original_time") or source.get("@timestamp") or ""
    )
    return {
        "Event": {
            "System": {
                "Channel": channel,
                "Computer": ev_sys.get("computer")
                or (source.get("device") or {}).get("name")
                or "",
                "EventID": int(event_id),
                "EventRecordID": ev_sys.get("event_record_id") or meta.get("original_event_uid"),
                "TimeCreated_attributes": {"SystemTime": sys_time},
            },
            "EventData": ev_data,
        }
    }


def build_promotion_patch(source: dict[str, Any]) -> dict[str, Any] | None:
    """Build partial ES update doc from an existing class_uid=1008 EVTX document."""
    raw = _synthesize_raw_event(source)
    if raw is None:
        return None
    converted = evtx_to_ocsf(raw)
    if converted.get("class_uid") == 1008:
        return None
    patch: dict[str, Any] = {}
    for field in _PROMOTED_FIELDS:
        if field in converted and converted[field] is not None:
            patch[field] = converted[field]
    return patch


class Command(BaseCommand):
    help = "Promote indexed EVTX class_uid=1008 Security 4688/4689 & Sysmon docs to OCSF activity classes."

    def add_arguments(self, parser) -> None:
        parser.add_argument(
            "--index", default="evtx-v2", help="Target ES index (default: evtx-v2)."
        )
        parser.add_argument("--case-name", default=None, help="Restrict to one ES case_name.")
        parser.add_argument("--batch-size", type=int, default=500, help="Bulk update batch size.")
        parser.add_argument("--limit", type=int, default=None, help="Max docs to inspect.")
        parser.add_argument(
            "--dry-run", action="store_true", help="Report counts without modifying ES."
        )

    def handle(self, *args, **options) -> None:
        es_url = getattr(settings, "ELASTICSEARCH_URL", None) or os.environ.get(
            "ELASTICSEARCH_URL", "http://elasticsearch:9200"
        )
        es = Elasticsearch(es_url, request_timeout=60)
        index = options["index"]
        batch_size = max(50, int(options["batch_size"]))
        limit = options.get("limit")
        dry_run = bool(options.get("dry_run"))

        filters: list[dict[str, Any]] = [
            {"term": {"class_uid": 1008}},
            {
                "bool": {
                    "should": [
                        {
                            "bool": {
                                "filter": [
                                    {"term": {"metadata.log_name": "Security"}},
                                    {"terms": {"metadata.event_code": PROMOTABLE_SECURITY_CODES}},
                                ]
                            }
                        },
                        {
                            "bool": {
                                "filter": [
                                    {
                                        "term": {
                                            "metadata.log_name": "Microsoft-Windows-Sysmon/Operational"
                                        }
                                    },
                                    {"terms": {"metadata.event_code": PROMOTABLE_SYSMON_CODES}},
                                ]
                            }
                        },
                    ],
                    "minimum_should_match": 1,
                }
            },
        ]
        if options.get("case_name"):
            filters.append({"term": {"case_name": options["case_name"]}})

        query = {"bool": {"filter": filters}}
        source_fields = ["evtx_raw", "unmapped", "metadata", "device", "@timestamp", "class_uid"]

        t0 = time.monotonic()
        scanned = 0
        promoted = 0
        skipped = 0
        class_counts: dict[int, int] = {}
        actions: list[dict[str, Any]] = []

        for hit in helpers.scan(
            es,
            index=index,
            query={"query": query, "_source": source_fields},
            size=batch_size,
            scroll="5m",
        ):
            if limit is not None and scanned >= limit:
                break
            scanned += 1
            patch = build_promotion_patch(hit.get("_source") or {})
            if not patch:
                skipped += 1
                continue
            cls = int(patch["class_uid"])
            class_counts[cls] = class_counts.get(cls, 0) + 1
            promoted += 1
            if not dry_run:
                actions.append(
                    {
                        "_op_type": "update",
                        "_index": hit["_index"],
                        "_id": hit["_id"],
                        "doc": patch,
                    }
                )
                if len(actions) >= batch_size:
                    helpers.bulk(es, actions, raise_on_error=False, stats_only=True)
                    actions.clear()

        if actions and not dry_run:
            helpers.bulk(es, actions, raise_on_error=False, stats_only=True)

        elapsed = time.monotonic() - t0
        mode = "DRY-RUN" if dry_run else "APPLIED"
        self.stdout.write(
            self.style.SUCCESS(
                f"[{mode}] scanned={scanned} promoted={promoted} skipped={skipped} "
                f"by_class={class_counts} ({elapsed:.2f}s)"
            )
        )
