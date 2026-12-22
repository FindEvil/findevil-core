"""Preserve raw API payloads (hashed) and optional OCSF-shaped Elasticsearch docs."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

from django.db import transaction

from processor.models import BecEvidenceBatch, Organization

logger = logging.getLogger(__name__)


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_payload(payload: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()


@transaction.atomic
def store_evidence_batch(
    organization: Organization,
    *,
    provider: str,
    source_id: str,
    window_start: Optional[datetime],
    window_end: Optional[datetime],
    records: list[Any],
    api_endpoint: str,
    tenant_or_customer_id: str,
    metadata: Optional[dict[str, Any]] = None,
) -> BecEvidenceBatch:
    """Persist one immutable batch of raw records for chain of custody."""
    collected_at = datetime.now(timezone.utc)
    envelope = {
        "provider": provider,
        "source_id": source_id,
        "api_endpoint": api_endpoint,
        "tenant_or_customer_id": tenant_or_customer_id,
        "window_start": window_start.isoformat() if window_start else None,
        "window_end": window_end.isoformat() if window_end else None,
        "collected_at": collected_at.isoformat(),
        "records": records,
        "metadata": metadata or {},
    }
    digest = sha256_payload(envelope)
    batch = BecEvidenceBatch.objects.create(
        organization=organization,
        provider=provider,
        source_id=source_id,
        window_start=window_start,
        window_end=window_end,
        collected_at=collected_at,
        payload_sha256=digest,
        record_count=len(records),
        payload=envelope,
        api_endpoint=api_endpoint[:512],
        tenant_or_customer_id=tenant_or_customer_id[:128],
    )
    return batch


def records_dedupe_key(record: dict[str, Any], *, source_id: str) -> str:
    """Stable id for incremental merges (vendor id when present)."""
    for key in ("id", "Id", "recordId", "uniqueId", "activityId", "alertId"):
        val = record.get(key)
        if val is None or val == "":
            continue
        if isinstance(val, (dict, list)):
            val = json.dumps(val, sort_keys=True, separators=(",", ":"), default=str)
        return f"{source_id}:{val}"
    return f"{source_id}:{sha256_payload(record)}"


def filter_new_records(
    records: Iterable[dict[str, Any]],
    *,
    source_id: str,
    seen_keys: set[str],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        key = records_dedupe_key(row, source_id=source_id)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(row)
    return out
