"""Elasticsearch signals index (signals-v1) management, bulk upsert, and retention."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from django.conf import settings
from elasticsearch import helpers

from .findings_es import compute_finding_doc_id

logger = logging.getLogger(__name__)

SIGNALS_INDEX_PHYSICAL = "signals-v1"
SIGNALS_INDEX_ALIAS = "signals"


def compute_signal_doc_id(
    case_name: str,
    rule_id: str,
    source_index: str,
    source_doc_id: str,
) -> str:
    """Deterministic signal _id (same inputs as Detection Finding REQ-ES-003)."""
    return compute_finding_doc_id(case_name, rule_id, source_index, source_doc_id)


def get_signals_index_mapping() -> dict[str, Any]:
    return {
        "settings": {
            "index.mapping.total_fields.limit": 2000,
        },
        "mappings": {
            "dynamic": False,
            "properties": {
                "@timestamp": {"type": "date"},
                "signal_id": {"type": "keyword"},
                "tier": {"type": "keyword"},
                "organization": {"type": "long"},
                "case_name": {"type": "keyword"},
                "system_name": {"type": "keyword"},
                "time": {"type": "long"},
                "rule_id": {"type": "keyword"},
                "rule_title": {
                    "type": "text",
                    "fields": {"keyword": {"type": "keyword"}},
                },
                "rule_level": {"type": "keyword"},
                "severity_id": {"type": "integer"},
                "source_index": {"type": "keyword"},
                "source_doc_id": {"type": "keyword"},
                "rule_engine": {"type": "keyword"},
                "detection_run_id": {"type": "long"},
                "correlated_finding_id": {"type": "keyword"},
                "attack_tags": {"type": "keyword"},
                "entities": {
                    "type": "object",
                    "dynamic": False,
                    "properties": {
                        "user_account": {"type": "keyword"},
                        "process_name": {"type": "keyword"},
                        "process_path": {"type": "keyword"},
                        "file_path": {"type": "keyword"},
                        "ip_address": {"type": "ip"},
                        "file_hash": {"type": "keyword"},
                    },
                },
            },
        },
    }


def ensure_signals_index_and_alias(es) -> None:
    from processor.parsers.es_index_settings import apply_default_index_settings
    from processor.parsers.es_readiness_cache import is_es_ready_cached, mark_es_ready

    if is_es_ready_cached(es, "signals", SIGNALS_INDEX_PHYSICAL):
        return
    mapping = get_signals_index_mapping()
    apply_default_index_settings(SIGNALS_INDEX_PHYSICAL, mapping)
    if not es.indices.exists(index=SIGNALS_INDEX_PHYSICAL):
        es.indices.create(index=SIGNALS_INDEX_PHYSICAL, body=mapping)
        logger.info("Created signals index %s", SIGNALS_INDEX_PHYSICAL)

    alias_info: dict[str, Any] = {}
    if es.indices.exists_alias(name=SIGNALS_INDEX_ALIAS):
        alias_info = es.indices.get_alias(name=SIGNALS_INDEX_ALIAS)

    if SIGNALS_INDEX_PHYSICAL not in alias_info:
        es.indices.update_aliases(
            body={
                "actions": [
                    {"add": {"index": SIGNALS_INDEX_PHYSICAL, "alias": SIGNALS_INDEX_ALIAS}}
                ]
            }
        )
        logger.info("Alias %s -> %s", SIGNALS_INDEX_ALIAS, SIGNALS_INDEX_PHYSICAL)

    mark_es_ready(es, "signals", SIGNALS_INDEX_PHYSICAL)


def _coerce_time_ms(raw: Any) -> int:
    if raw is None or raw == "":
        return 0
    try:
        if isinstance(raw, (int, float)):
            return int(raw)
        text = str(raw).strip()
        if text.isdigit():
            return int(text)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp() * 1000)
    except (TypeError, ValueError):
        return 0


def finalize_signal_document(signal: dict[str, Any]) -> dict[str, Any]:
    """Attach @timestamp and normalize time for indexing."""
    doc = dict(signal)
    ts_ms = _coerce_time_ms(doc.get("time"))
    doc["time"] = ts_ms
    if ts_ms:
        doc["@timestamp"] = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    else:
        doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
    signal_id = doc.get("signal_id")
    if signal_id:
        doc["signal_id"] = str(signal_id)
    return doc


def bulk_upsert_signals(es, signals: list[dict[str, Any]]) -> tuple[int, int]:
    """Bulk index signals with deterministic ids. Returns (success_count, error_count)."""
    if not signals:
        return 0, 0

    ensure_signals_index_and_alias(es)
    actions = []
    for signal in signals:
        doc = finalize_signal_document(signal)
        doc_id = str(doc.get("signal_id") or "")
        if not doc_id:
            doc_id = compute_signal_doc_id(
                doc.get("case_name", ""),
                doc.get("rule_id", ""),
                doc.get("source_index", ""),
                doc.get("source_doc_id", ""),
            )
            doc["signal_id"] = doc_id
        actions.append(
            {
                "_op_type": "index",
                "_index": SIGNALS_INDEX_ALIAS,
                "_id": doc_id,
                "_source": doc,
            }
        )

    success, errors = helpers.bulk(es, actions, raise_on_error=False, stats_only=False)
    error_count = len(errors) if isinstance(errors, list) else 0
    return int(success), error_count


def signals_per_host_max() -> int:
    return max(100, int(getattr(settings, "SIGNAL_RETENTION_PER_HOST_MAX", 5000)))


def signals_max_age_days() -> int:
    return max(1, int(getattr(settings, "SIGNAL_RETENTION_MAX_AGE_DAYS", 30)))


def _host_scope_filter(*, case_name: str, system_name: str) -> list[dict[str, Any]]:
    return [
        {"term": {"case_name": case_name}},
        {"term": {"system_name": system_name}},
    ]


def prune_signals_older_than(
    es,
    *,
    case_name: str,
    system_name: str,
    max_age_days: int | None = None,
) -> int:
    """Delete signals for a host older than the retention window."""
    days = signals_max_age_days() if max_age_days is None else max(1, int(max_age_days))
    cutoff_ms = int((datetime.now(timezone.utc) - timedelta(days=days)).timestamp() * 1000)
    try:
        resp = es.delete_by_query(
            index=SIGNALS_INDEX_ALIAS,
            body={
                "query": {
                    "bool": {
                        "must": [
                            *_host_scope_filter(case_name=case_name, system_name=system_name),
                            {"range": {"time": {"lt": cutoff_ms}}},
                        ]
                    }
                }
            },
            refresh=True,
            conflicts="proceed",
        )
        return int(resp.get("deleted") or 0)
    except Exception:
        logger.exception(
            "Signal age retention failed case=%s system=%s",
            case_name,
            system_name,
        )
        return 0


def prune_signals_over_per_host_cap(
    es,
    *,
    case_name: str,
    system_name: str,
    per_host_max: int | None = None,
) -> int:
    """Keep only the newest *per_host_max* signals for a host (by event time)."""
    cap = signals_per_host_max() if per_host_max is None else max(1, int(per_host_max))
    try:
        count_resp = es.count(
            index=SIGNALS_INDEX_ALIAS,
            body={
                "query": {
                    "bool": {
                        "filter": _host_scope_filter(case_name=case_name, system_name=system_name)
                    }
                }
            },
        )
        total = int(count_resp.get("count") or 0)
    except Exception:
        logger.debug(
            "Signal cap count failed case=%s system=%s", case_name, system_name, exc_info=True
        )
        return 0

    excess = total - cap
    if excess <= 0:
        return 0

    deleted = 0
    while excess > 0:
        batch = min(excess, 500)
        try:
            resp = es.search(
                index=SIGNALS_INDEX_ALIAS,
                body={
                    "size": batch,
                    "sort": [{"time": {"order": "asc"}}, {"signal_id": {"order": "asc"}}],
                    "_source": False,
                    "query": {
                        "bool": {
                            "filter": _host_scope_filter(
                                case_name=case_name, system_name=system_name
                            )
                        }
                    },
                },
            )
        except Exception:
            logger.exception(
                "Signal cap search failed case=%s system=%s",
                case_name,
                system_name,
            )
            break
        hits = resp.get("hits", {}).get("hits") or []
        if not hits:
            break
        actions = [
            {"_op_type": "delete", "_index": SIGNALS_INDEX_ALIAS, "_id": hit["_id"]}
            for hit in hits
            if hit.get("_id")
        ]
        if not actions:
            break
        _, errors = helpers.bulk(es, actions, raise_on_error=False, stats_only=False)
        if errors:
            logger.warning(
                "Signal cap bulk delete had errors case=%s system=%s count=%s",
                case_name,
                system_name,
                len(errors) if isinstance(errors, list) else errors,
            )
        removed = len(actions)
        deleted += removed
        excess -= removed
        if removed < batch:
            break
    if deleted:
        try:
            es.indices.refresh(index=SIGNALS_INDEX_ALIAS)
        except Exception:
            logger.debug("Refresh after signal cap prune failed", exc_info=True)
    return deleted


def fetch_signals_by_ids(
    es,
    *,
    case_name: str,
    signal_ids: list[str],
) -> dict[str, dict[str, Any]]:
    """Load signal documents by id, scoped to case_name (tenant isolation)."""
    unique = sorted({str(s).strip() for s in signal_ids if s is not None and str(s).strip()})
    if not unique or not case_name:
        return {}
    result: dict[str, dict[str, Any]] = {}
    # Elasticsearch mget is capped; batch for large correlated findings.
    batch_size = 200
    for start in range(0, len(unique), batch_size):
        chunk = unique[start : start + batch_size]
        try:
            resp = es.mget(index=SIGNALS_INDEX_ALIAS, body={"ids": chunk})
        except Exception:
            logger.exception("fetch_signals_by_ids mget failed case=%s", case_name)
            continue
        docs = resp.get("docs") or []
        for item in docs:
            if not item.get("found"):
                continue
            source = item.get("_source") if isinstance(item.get("_source"), dict) else {}
            if str(source.get("case_name") or "") != case_name:
                continue
            sid = str(source.get("signal_id") or item.get("_id") or "")
            if not sid:
                continue
            result[sid] = source
    return result


def list_signals_for_host(
    es,
    *,
    case_name: str,
    system_name: str,
    max_docs: int | None = None,
) -> list[dict[str, Any]]:
    """Load signals for correlation (newest first, capped for safety)."""
    cap = max_docs if max_docs is not None else signals_per_host_max()
    cap = max(1, min(cap, signals_per_host_max()))
    try:
        resp = es.search(
            index=SIGNALS_INDEX_ALIAS,
            body={
                "size": cap,
                "sort": [{"time": {"order": "desc"}}, {"signal_id": {"order": "asc"}}],
                "query": {
                    "bool": {
                        "filter": _host_scope_filter(case_name=case_name, system_name=system_name)
                    }
                },
            },
        )
    except Exception:
        logger.exception(
            "list_signals_for_host failed case=%s system=%s",
            case_name,
            system_name,
        )
        return []
    hits = resp.get("hits", {}).get("hits") or []
    docs: list[dict[str, Any]] = []
    for hit in hits:
        source = hit.get("_source") if isinstance(hit.get("_source"), dict) else {}
        doc = dict(source)
        if hit.get("_id") and not doc.get("signal_id"):
            doc["signal_id"] = hit["_id"]
        docs.append(doc)
    return docs


def bulk_update_signal_correlation_links(
    es,
    signal_id_to_finding_id: dict[str, str],
) -> int:
    """Set correlated_finding_id on signals (idempotent partial updates)."""
    if not signal_id_to_finding_id:
        return 0
    ensure_signals_index_and_alias(es)
    actions = []
    for signal_id, finding_id in sorted(signal_id_to_finding_id.items()):
        if not signal_id or not finding_id:
            continue
        actions.append(
            {
                "_op_type": "update",
                "_index": SIGNALS_INDEX_ALIAS,
                "_id": signal_id,
                "doc": {"correlated_finding_id": finding_id},
                "doc_as_upsert": False,
            }
        )
    if not actions:
        return 0
    success, errors = helpers.bulk(es, actions, raise_on_error=False, stats_only=False)
    if errors:
        logger.warning(
            "bulk_update_signal_correlation_links had %s error(s)",
            len(errors) if isinstance(errors, list) else errors,
        )
    return int(success)


def apply_signal_retention_for_host(
    es,
    *,
    case_name: str,
    system_name: str,
) -> dict[str, int]:
    """Age-based then cap-based cleanup for one host scope."""
    deleted_age = prune_signals_older_than(es, case_name=case_name, system_name=system_name)
    deleted_cap = prune_signals_over_per_host_cap(es, case_name=case_name, system_name=system_name)
    return {"deleted_age": deleted_age, "deleted_cap": deleted_cap}
