"""Batched host fleet summary endpoint for the Hosts workbench (#790).

Returns per-host parse totals, latest acquisition summary, analyst triage tag
counts, and optional Elasticsearch detection finding counts in a constant number
of queries (no N+1, no impact on ``/api/organizations/``).
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from typing import Any

from django.db import connection
from django.db.models import Count, Q, Sum
from django.db.models.functions import Coalesce
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.acquisition_job_service import acquisition_display_id
from processor.identity_artifacts import get_case_name_for_es
from processor.models import AcquisitionJob, Organization, ProcessedFile, RecordTag, System
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.findings_es import FINDINGS_INDEX_ALIAS
from processor.tenant_permissions import check_org_access

logger = logging.getLogger(__name__)

_COLLECTION_PREFIX_RE = re.compile(r"^\d{14}-")
_ES_REQUEST_TIMEOUT_S = 3
_ES_SYSTEM_BUCKETS_SIZE = 5000


def _host_name_aliases(host: str) -> list[str]:
    """Return candidate aliases for a host label (mirrors incident-timeline-hosts.ts)."""
    raw = host.strip()
    if not raw:
        return []
    aliases: list[str] = [raw]
    stripped = _COLLECTION_PREFIX_RE.sub("", raw)
    if stripped and stripped != raw:
        aliases.append(stripped)
    first_label = stripped.split(".", 1)[0].strip()
    if first_label and first_label not in aliases:
        aliases.append(first_label)
    return aliases


def _build_host_alias_index(
    systems: list[dict[str, Any]],
) -> tuple[dict[str, set[int]], dict[str, set[int]]]:
    """Build exact and lowercased-alias lookup tables mapping labels to system IDs."""
    exact: dict[str, set[int]] = defaultdict(set)
    aliased: dict[str, set[int]] = defaultdict(set)

    for row in systems:
        sys_id = int(row["id"])
        for field in ("es_system_name", "name", "hostname", "folder_path"):
            raw = (row.get(field) or "").strip()
            if not raw:
                continue
            exact[raw].add(sys_id)
            for alias in _host_name_aliases(raw):
                aliased[alias.lower()].add(sys_id)

    return exact, aliased


def _resolve_system_id(
    label: str,
    exact: dict[str, set[int]],
    aliased: dict[str, set[int]],
) -> int | None:
    """Resolve an ES / RecordTag ``system_name`` to one System ID, or None if ambiguous."""
    wanted = (label or "").strip()
    if not wanted:
        return None

    exact_hits = exact.get(wanted)
    if exact_hits:
        return next(iter(exact_hits)) if len(exact_hits) == 1 else None

    alias_hits: set[int] = set()
    for alias in _host_name_aliases(wanted):
        matched = aliased.get(alias.lower())
        if matched:
            alias_hits.update(matched)
    return next(iter(alias_hits)) if len(alias_hits) == 1 else None


def _empty_host_entry() -> dict[str, Any]:
    return {
        "findings_count": 0,
        "high_plus_findings_count": 0,
        "highest_severity_id": None,
        "malicious_tags": 0,
        "suspicious_tags": 0,
        "parse": {
            "files_total": 0,
            "files_completed": 0,
            "files_failed": 0,
            "files_parsing": 0,
            "files_pending": 0,
            "records_indexed": 0,
            "records_failed": 0,
        },
        "latest_acquisition": None,
    }


def _iso_or_none(value: Any) -> str | None:
    return value.isoformat() if value is not None else None


def _load_latest_acquisitions(organization_id: int) -> dict[int, dict[str, Any]]:
    qs = AcquisitionJob.objects.filter(organization_id=organization_id).order_by(
        "system_id", "-created_at", "-id"
    )
    fields = (
        "id",
        "system_id",
        "status",
        "source",
        "provider",
        "created_at",
        "completed_at",
    )
    if connection.vendor == "postgresql":
        rows = list(qs.distinct("system_id").values(*fields))
    else:
        rows = []
        seen: set[int] = set()
        for row in qs.values(*fields):
            sid = int(row["system_id"])
            if sid in seen:
                continue
            seen.add(sid)
            rows.append(row)

    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        job_id = int(row["id"])
        result[int(row["system_id"])] = {
            "id": job_id,
            "acquisition_display_id": acquisition_display_id(job_id),
            "status": row["status"],
            "source": row["source"],
            "provider": row["provider"] or "",
            "created_at": _iso_or_none(row["created_at"]),
            "completed_at": _iso_or_none(row["completed_at"]),
        }
    return result


def _load_es_findings_by_system(case_name: str) -> tuple[bool, list[dict[str, Any]]]:
    """Run one ES terms aggregation for findings per ``system_name``.

    Returns ``(es_available, buckets)``. Never raises so Postgres summaries still
    render when Elasticsearch is degraded or unavailable.
    """
    try:
        es = elasticsearch_client_from_settings()
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"case_name": case_name}},
                        {"term": {"type": "detection_finding"}},
                    ]
                }
            },
            "aggs": {
                "by_system": {
                    "terms": {
                        "field": "system_name",
                        "size": _ES_SYSTEM_BUCKETS_SIZE,
                    },
                    "aggs": {
                        "max_severity": {"max": {"field": "severity_id"}},
                        "high_plus": {
                            "filter": {"range": {"severity_id": {"gte": 4}}},
                        },
                    },
                }
            },
        }
        resp = es.search(
            index=FINDINGS_INDEX_ALIAS,
            body=body,
            request_timeout=_ES_REQUEST_TIMEOUT_S,
        )
        buckets = resp.get("aggregations", {}).get("by_system", {}).get("buckets", [])
        return True, buckets if isinstance(buckets, list) else []
    except Exception as exc:
        logger.warning(
            "hosts-summary ES aggregation unavailable for case_name=%s: %s",
            case_name,
            exc,
        )
        return False, []


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_hosts_summary(request, organization_id):
    """GET /api/organizations/<organization_id>/hosts-summary/."""
    if denied := check_org_access(request, organization_id, "organization_hosts_summary"):
        return denied

    org = Organization.objects.filter(id=organization_id).only("id", "folder_path").first()
    if org is None:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    systems = list(
        System.objects.filter(organization_id=org.id).values(
            "id", "name", "hostname", "folder_path", "es_system_name"
        )
    )
    exact_idx, alias_idx = _build_host_alias_index(systems)
    hosts: dict[str, dict[str, Any]] = {str(row["id"]): _empty_host_entry() for row in systems}

    # 1. ProcessedFile parse totals (single SQL GROUP BY).
    parse_rows = (
        ProcessedFile.objects.filter(system__organization_id=org.id)
        .values("system_id")
        .annotate(
            files_total=Count("id"),
            files_completed=Count("id", filter=Q(status="COMPLETED")),
            files_failed=Count("id", filter=Q(status="FAILED")),
            files_parsing=Count("id", filter=Q(status="PARSING")),
            files_pending=Count("id", filter=Q(status="PENDING")),
            records_indexed=Coalesce(Sum("records_processed"), 0),
            records_failed=Coalesce(Sum("failed_records"), 0),
        )
    )
    for row in parse_rows:
        entry = hosts.get(str(row["system_id"]))
        if entry is None:
            continue
        entry["parse"] = {
            "files_total": int(row["files_total"] or 0),
            "files_completed": int(row["files_completed"] or 0),
            "files_failed": int(row["files_failed"] or 0),
            "files_parsing": int(row["files_parsing"] or 0),
            "files_pending": int(row["files_pending"] or 0),
            "records_indexed": int(row["records_indexed"] or 0),
            "records_failed": int(row["records_failed"] or 0),
        }

    # 2. Latest AcquisitionJob per host (single SQL query).
    latest_acqs = _load_latest_acquisitions(org.id)
    for sys_id, acq_payload in latest_acqs.items():
        entry = hosts.get(str(sys_id))
        if entry is not None:
            entry["latest_acquisition"] = acq_payload

    # 3. RecordTag counts (single SQL GROUP BY).
    tag_rows = (
        RecordTag.objects.filter(
            organization_id=org.id,
            tag__in=[RecordTag.TAG_MALICIOUS, RecordTag.TAG_SUSPICIOUS],
        )
        .values("system_name", "tag")
        .annotate(cnt=Count("id"))
    )
    for row in tag_rows:
        sys_id = _resolve_system_id(row["system_name"], exact_idx, alias_idx)
        if sys_id is None:
            continue
        entry = hosts.get(str(sys_id))
        if entry is None:
            continue
        if row["tag"] == RecordTag.TAG_MALICIOUS:
            entry["malicious_tags"] += int(row["cnt"] or 0)
        elif row["tag"] == RecordTag.TAG_SUSPICIOUS:
            entry["suspicious_tags"] += int(row["cnt"] or 0)

    # 4. Optional Elasticsearch findings aggregation.
    case_name = get_case_name_for_es(org)
    es_available, es_buckets = _load_es_findings_by_system(case_name)
    for bucket in es_buckets:
        if not isinstance(bucket, dict):
            continue
        key = str(bucket.get("key") or "")
        sys_id = _resolve_system_id(key, exact_idx, alias_idx)
        if sys_id is None:
            continue
        entry = hosts.get(str(sys_id))
        if entry is None:
            continue
        entry["findings_count"] += int(bucket.get("doc_count") or 0)
        high_plus_val = bucket.get("high_plus", {}).get("doc_count")
        entry["high_plus_findings_count"] += int(high_plus_val or 0)
        max_sev_raw = bucket.get("max_severity", {}).get("value")
        if max_sev_raw is not None:
            sev = int(max_sev_raw)
            prev = entry["highest_severity_id"]
            entry["highest_severity_id"] = sev if prev is None else max(prev, sev)

    return Response(
        {
            "organization_id": org.id,
            "es_available": es_available,
            "hosts": hosts,
        }
    )
