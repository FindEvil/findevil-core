"""Backfill legacy Elasticsearch triage tags (m/s/g) into Postgres RecordTag."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from processor.es_indices import CASE_ARTIFACT_ES_INDICES
from processor.models import Organization, RecordTag
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.user_artifacts import get_case_name_for_es

_TAG_PRIORITY = ("m", "s", "g")


def _pick_tag(raw_tags: Any) -> str:
    if isinstance(raw_tags, str):
        candidates = [raw_tags.strip().lower()]
    elif isinstance(raw_tags, list):
        candidates = [str(t).strip().lower() for t in raw_tags]
    else:
        return ""
    for prio in _TAG_PRIORITY:
        if prio in candidates:
            return prio
    return ""


def _parse_ts(raw: Any):
    if not raw:
        return None
    dt = parse_datetime(str(raw).strip())
    if dt is None:
        return None
    if timezone.is_naive(dt):
        return timezone.make_aware(dt, timezone.utc)
    return dt


class Command(BaseCommand):
    help = "Backfill triage tags (m/s/g) from Elasticsearch documents into Postgres RecordTag."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Scan and count matching tagged ES documents without writing to Postgres.",
        )
        parser.add_argument(
            "--organization",
            type=int,
            default=None,
            help="Optional Organization primary key to backfill a single organization.",
        )
        parser.add_argument(
            "--page-size",
            type=int,
            default=200,
            help="ES search_after page size (default 200, max 200).",
        )

    def handle(self, *args, **options):
        dry_run: bool = bool(options["dry_run"])
        org_id = options["organization"]
        page_size = max(1, min(int(options["page_size"]), 200))

        orgs = Organization.objects.all()
        if org_id is not None:
            orgs = orgs.filter(id=org_id)
        org_by_case = {get_case_name_for_es(org): org for org in orgs}
        if not org_by_case:
            self.stdout.write("No matching organizations found.")
            return

        filters: list[dict[str, Any]] = [{"terms": {"tags": list(_TAG_PRIORITY)}}]
        if org_id is not None:
            filters.append({"terms": {"case_name": list(org_by_case.keys())}})

        es = elasticsearch_client_from_settings()
        indices = ",".join(CASE_ARTIFACT_ES_INDICES)
        search_after = None
        scanned = 0
        upserted = 0
        skipped_unknown_org = 0

        while True:
            body: dict[str, Any] = {
                "size": page_size,
                "sort": [
                    {"@timestamp": {"order": "asc", "unmapped_type": "date"}},
                    {"_doc": {"order": "asc"}},
                ],
                "_source": ["case_name", "system_name", "@timestamp", "tags"],
                "query": {"bool": {"filter": filters}},
            }
            if search_after is not None:
                body["search_after"] = search_after

            resp = es.search(
                index=indices,
                body=body,
                ignore_unavailable=True,
                allow_no_indices=True,
            )
            hits = (resp.get("hits") or {}).get("hits") or []
            if not hits:
                break

            for hit in hits:
                scanned += 1
                src = hit.get("_source") or {}
                case_name = str(src.get("case_name") or "").strip()
                org = org_by_case.get(case_name)
                if org is None:
                    skipped_unknown_org += 1
                    continue
                tag = _pick_tag(src.get("tags"))
                if not tag:
                    continue
                if not dry_run:
                    defaults: dict[str, Any] = {
                        "tag": tag,
                        "system_name": str(src.get("system_name") or "").strip()[:255],
                    }
                    ts = _parse_ts(src.get("@timestamp"))
                    if ts is not None:
                        defaults["event_timestamp"] = ts
                    RecordTag.objects.update_or_create(
                        organization=org,
                        es_index=str(hit.get("_index") or "").strip()[:256],
                        es_doc_id=str(hit.get("_id") or "").strip()[:512],
                        defaults=defaults,
                    )
                upserted += 1

            if len(hits) < page_size:
                break
            next_cursor = hits[-1].get("sort")
            if not next_cursor or next_cursor == search_after:
                break
            search_after = next_cursor

        mode = "DRY-RUN" if dry_run else "APPLIED"
        self.stdout.write(
            self.style.SUCCESS(
                f"[{mode}] scanned={scanned} upserted={upserted} "
                f"skipped_unknown_org={skipped_unknown_org}"
            )
        )
