"""Org-scoped Postgres triage tags API (RecordTag) and ES hydration for Incident Timeline."""

from __future__ import annotations

import logging
from datetime import datetime
from datetime import timezone as dt_tz
from typing import Any
from urllib.parse import quote

from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from processor.models import Organization, RecordTag
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.tenant_permissions import check_org_access
from processor.user_artifacts import get_case_name_for_es

logger = logging.getLogger(__name__)

RECORD_TAG_LOOKUP_MAX = 500
RECORD_TAG_BULK_MAX = 200
RECORD_TAG_TIMELINE_MAX = 10_000
RECORD_TAG_MGET_CHUNK = 200


def record_tag_key(es_index: str, es_doc_id: str) -> str:
    """Stable encoded key matching frontend ``recordTagKey`` and ``recordCommentPresenceKey``."""
    return f"{quote(es_index, safe='')}::{quote(es_doc_id, safe='')}"


def _parse_event_timestamp(raw: Any):
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and raw > 0:
        return datetime.fromtimestamp(float(raw) / 1000.0, tz=dt_tz.utc)
    s = str(raw).strip()
    if not s:
        return None
    dt = parse_datetime(s)
    if dt is None:
        return None
    if timezone.is_naive(dt):
        return timezone.make_aware(dt, timezone.utc)
    return dt


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def record_tags_lookup(request, organization_id):
    """POST /api/organizations/<id>/record-tags/lookup/ -> {"tags": {"<idx>::<id>": ["m"]}}."""
    if denied := check_org_access(request, organization_id, "record_tags_lookup"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    records = request.data.get("records")
    if not isinstance(records, list):
        return Response({"error": "records must be an array"}, status=status.HTTP_400_BAD_REQUEST)
    if len(records) == 0:
        return Response({"tags": {}})
    if len(records) > RECORD_TAG_LOOKUP_MAX:
        return Response(
            {"error": f"At most {RECORD_TAG_LOOKUP_MAX} records per request"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in records:
        if not isinstance(item, dict):
            continue
        ei = str(item.get("es_index") or "").strip()
        eid = str(item.get("es_doc_id") or "").strip()
        if not ei or not eid:
            continue
        pair = (ei, eid)
        if pair not in seen:
            seen.add(pair)
            pairs.append(pair)

    if not pairs:
        return Response({"tags": {}})

    q = Q()
    for ei, eid in pairs:
        q |= Q(es_index=ei, es_doc_id=eid)

    rows = (
        RecordTag.objects.filter(organization=org)
        .filter(q)
        .values_list("es_index", "es_doc_id", "tag")
    )
    tag_map: dict[str, list[str]] = {}
    for ei, eid, tag in rows:
        tag_map[record_tag_key(ei, eid)] = [tag]
    return Response({"tags": tag_map})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def record_tags_bulk(request, organization_id):
    """POST /api/organizations/<id>/record-tags/bulk/ to upsert or clear Postgres RecordTag rows."""
    if denied := check_org_access(request, organization_id, "record_tags_bulk"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    raw_updates = request.data.get("updates")
    if not isinstance(raw_updates, list) or not raw_updates:
        return Response(
            {"error": "updates must be a non-empty array"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if len(raw_updates) > RECORD_TAG_BULK_MAX:
        return Response(
            {"error": f"At most {RECORD_TAG_BULK_MAX} updates per request"},
            status=status.HTTP_400_BAD_REQUEST,
        )

    normalized: list[dict[str, Any]] = []
    for entry in raw_updates:
        if not isinstance(entry, dict):
            return Response(
                {"error": "each update item must be an object"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        ei = str(entry.get("es_index") or "").strip()
        eid = str(entry.get("es_doc_id") or "").strip()
        if not ei or len(ei) > 256:
            return Response({"error": "invalid es_index"}, status=status.HTTP_400_BAD_REQUEST)
        if not eid or len(eid) > 512:
            return Response({"error": "invalid es_doc_id"}, status=status.HTTP_400_BAD_REQUEST)
        raw_tag = entry.get("tag")
        tag_val = "" if raw_tag is None else str(raw_tag).strip().lower()
        if tag_val and tag_val not in RecordTag.VALID_TAGS:
            return Response(
                {"error": "tag must be one of m, s, g, or empty"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        normalized.append(
            {
                "es_index": ei,
                "es_doc_id": eid,
                "tag": tag_val,
                "event_timestamp": _parse_event_timestamp(entry.get("event_timestamp")),
                "system_name": str(entry.get("system_name") or "").strip()[:255],
            }
        )

    updated = 0
    deleted = 0
    with transaction.atomic():
        for item in normalized:
            if not item["tag"]:
                del_count, _ = RecordTag.objects.filter(
                    organization=org,
                    es_index=item["es_index"],
                    es_doc_id=item["es_doc_id"],
                ).delete()
                deleted += del_count
            else:
                defaults: dict[str, Any] = {
                    "tag": item["tag"],
                    "updated_by": request.user,
                }
                if item["event_timestamp"] is not None:
                    defaults["event_timestamp"] = item["event_timestamp"]
                if item["system_name"]:
                    defaults["system_name"] = item["system_name"]
                RecordTag.objects.update_or_create(
                    organization=org,
                    es_index=item["es_index"],
                    es_doc_id=item["es_doc_id"],
                    defaults=defaults,
                )
                updated += 1

    return Response({"updated": updated, "deleted": deleted})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def record_tags_timeline(request, organization_id):
    """GET /api/organizations/<id>/record-tags/timeline/ -> ES-hydrated hits from RecordTag."""
    if denied := check_org_access(request, organization_id, "record_tags_timeline"):
        return denied
    try:
        org = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    raw_limit = request.GET.get("limit")
    if raw_limit is not None and str(raw_limit).strip():
        try:
            limit = max(1, min(int(raw_limit), RECORD_TAG_TIMELINE_MAX))
        except (TypeError, ValueError):
            return Response(
                {"error": "limit must be an integer"}, status=status.HTTP_400_BAD_REQUEST
            )
    else:
        limit = RECORD_TAG_TIMELINE_MAX

    raw_tags = (request.GET.get("tags") or "m,s").strip().lower()
    requested_tags = [t.strip() for t in raw_tags.split(",") if t.strip() in RecordTag.VALID_TAGS]
    if not requested_tags:
        requested_tags = [RecordTag.TAG_MALICIOUS, RecordTag.TAG_SUSPICIOUS]

    has_postgres_tags = RecordTag.objects.filter(organization=org).exists()
    rows = list(
        RecordTag.objects.filter(organization=org, tag__in=requested_tags).order_by(
            "event_timestamp", "id"
        )[:limit]
    )
    if not rows:
        return Response(
            {
                "hits": [],
                "total": 0,
                "source": "postgres",
                "has_postgres_tags": has_postgres_tags,
            }
        )

    es = elasticsearch_client_from_settings()
    expected_case_name = get_case_name_for_es(org)
    hydrated: list[dict[str, Any]] = []

    for offset in range(0, len(rows), RECORD_TAG_MGET_CHUNK):
        chunk = rows[offset : offset + RECORD_TAG_MGET_CHUNK]
        try:
            resp = es.mget(
                body={"docs": [{"_index": row.es_index, "_id": row.es_doc_id} for row in chunk]}
            )
        except Exception as exc:
            logger.warning("record_tags_timeline mget failed org_id=%s: %s", org.id, exc)
            return Response(
                {"error": "Elasticsearch unavailable while hydrating tagged records"},
                status=status.HTTP_502_BAD_GATEWAY,
            )

        docs = (resp or {}).get("docs") or []
        for row, doc_resp in zip(chunk, docs):
            if not isinstance(doc_resp, dict) or not doc_resp.get("found"):
                continue
            source = dict(doc_resp.get("_source") or {})
            doc_case = source.get("case_name")
            if doc_case and doc_case != expected_case_name:
                continue
            source["tags"] = [row.tag]
            hydrated.append(
                {
                    "_index": str(doc_resp.get("_index") or row.es_index),
                    "_id": str(doc_resp.get("_id") or row.es_doc_id),
                    "_source": source,
                }
            )

    hydrated.sort(
        key=lambda h: str((h.get("_source") or {}).get("@timestamp") or ""),
    )
    return Response(
        {
            "hits": hydrated,
            "total": len(hydrated),
            "source": "postgres",
            "has_postgres_tags": has_postgres_tags,
        }
    )
