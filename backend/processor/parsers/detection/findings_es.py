"""Elasticsearch findings index (findings-v1) management and bulk upsert."""

from __future__ import annotations

import logging
from typing import Any

from elasticsearch import helpers

from ..document_id import hashed_document_id

logger = logging.getLogger(__name__)

FINDINGS_INDEX_PHYSICAL = "findings-v1"
FINDINGS_INDEX_ALIAS = "findings"


def compute_finding_doc_id(
    case_name: str,
    rule_id: str,
    source_index: str,
    source_doc_id: str,
) -> str:
    """Deterministic finding _id per REQ-ES-003."""
    return hashed_document_id(case_name, rule_id, source_index, source_doc_id)


def get_findings_index_mapping() -> dict[str, Any]:
    return {
        "settings": {
            "index.mapping.total_fields.limit": 5000,
        },
        "mappings": {
            "dynamic": False,
            "properties": {
                "@timestamp": {"type": "date"},
                "type": {"type": "keyword"},
                "case_name": {"type": "keyword"},
                "system_name": {"type": "keyword"},
                "class_uid": {"type": "integer"},
                "type_uid": {"type": "long"},
                "activity_id": {"type": "integer"},
                "category_uid": {"type": "integer"},
                "severity_id": {"type": "integer"},
                "status_id": {"type": "integer"},
                "is_alert": {"type": "boolean"},
                "time": {"type": "long"},
                "message": {"type": "text"},
                "device": {
                    "properties": {
                        "name": {
                            "type": "text",
                            "fields": {"keyword": {"type": "keyword"}},
                        },
                        "type_id": {"type": "integer"},
                    }
                },
                "finding_info": {
                    "properties": {
                        "uid": {"type": "keyword"},
                        "title": {
                            "type": "text",
                            "fields": {"keyword": {"type": "keyword"}},
                        },
                        "desc": {"type": "text"},
                    }
                },
                "metadata": {
                    "type": "object",
                    "dynamic": False,
                    "properties": {
                        "version": {"type": "keyword"},
                        "event_code": {"type": "keyword"},
                        "log_name": {"type": "keyword"},
                        "original_event_uid": {"type": "keyword"},
                        "mapping_version": {"type": "keyword"},
                        "product": {
                            "properties": {
                                "name": {"type": "keyword"},
                                "vendor_name": {"type": "keyword"},
                            }
                        },
                    },
                },
                "resources": {
                    "type": "nested",
                    "properties": {
                        "name": {"type": "keyword"},
                        "uid": {"type": "keyword"},
                        "role_id": {"type": "integer"},
                        "type": {"type": "keyword"},
                    },
                },
                "unmapped": {
                    "type": "object",
                    "dynamic": False,
                    "properties": {
                        "rule_engine": {"type": "keyword"},
                        "engine": {"type": "keyword"},
                        "rule_id": {"type": "keyword"},
                        "rule_level": {"type": "keyword"},
                        "channel": {"type": "keyword"},
                        "event_id": {"type": "integer"},
                        "record_id": {"type": "keyword"},
                        "details": {"type": "text"},
                        "extra_field_info": {"type": "text"},
                        "source_index": {"type": "keyword"},
                        "source_doc_id": {"type": "keyword"},
                        "script_block_id": {"type": "keyword"},
                        "artifact_type": {"type": "keyword"},
                        "item_kind": {"type": "keyword"},
                        "vendor_id": {"type": "keyword"},
                        "edr_agent_id": {"type": "keyword"},
                        "edr_agent_uuid": {"type": "keyword"},
                        "system_linked": {"type": "boolean"},
                        "classification": {"type": "keyword"},
                        "confidence_level": {"type": "keyword"},
                        "file_path": {"type": "text"},
                        "alert_source": {"type": "keyword"},
                        "rule_name": {"type": "keyword"},
                        "finding_kind": {"type": "keyword"},
                        "correlation_rule_id": {"type": "keyword"},
                        "signal_ids": {"type": "keyword"},
                        "correlation_signal_rule_ids": {"type": "keyword"},
                        "correlation_entity_field": {"type": "keyword"},
                        "correlation_entity_value": {"type": "keyword"},
                        "correlation_first_seen": {"type": "long"},
                        "correlation_last_seen": {"type": "long"},
                    },
                },
            },
        },
    }


def ensure_findings_index_and_alias(es) -> None:
    from processor.parsers.es_index_settings import apply_default_index_settings
    from processor.parsers.es_readiness_cache import is_es_ready_cached, mark_es_ready

    if is_es_ready_cached(es, "findings", FINDINGS_INDEX_PHYSICAL):
        return
    mapping = get_findings_index_mapping()
    apply_default_index_settings(FINDINGS_INDEX_PHYSICAL, mapping)
    if not es.indices.exists(index=FINDINGS_INDEX_PHYSICAL):
        es.indices.create(index=FINDINGS_INDEX_PHYSICAL, body=mapping)
        logger.info("Created findings index %s", FINDINGS_INDEX_PHYSICAL)

    alias_info: dict[str, Any] = {}
    if es.indices.exists_alias(name=FINDINGS_INDEX_ALIAS):
        alias_info = es.indices.get_alias(name=FINDINGS_INDEX_ALIAS)

    if FINDINGS_INDEX_PHYSICAL not in alias_info:
        es.indices.update_aliases(
            body={
                "actions": [
                    {"add": {"index": FINDINGS_INDEX_PHYSICAL, "alias": FINDINGS_INDEX_ALIAS}}
                ]
            }
        )
        logger.info("Alias %s -> %s", FINDINGS_INDEX_ALIAS, FINDINGS_INDEX_PHYSICAL)

    try:
        es.indices.put_mapping(
            index=FINDINGS_INDEX_PHYSICAL,
            body={
                "properties": {
                    "metadata": {
                        "properties": {
                            "product": {
                                "properties": {
                                    "name": {"type": "keyword"},
                                    "vendor_name": {"type": "keyword"},
                                }
                            }
                        }
                    },
                    "unmapped": {
                        "properties": {
                            "engine": {"type": "keyword"},
                            "artifact_type": {"type": "keyword"},
                            "item_kind": {"type": "keyword"},
                            "vendor_id": {"type": "keyword"},
                            "edr_agent_id": {"type": "keyword"},
                            "edr_agent_uuid": {"type": "keyword"},
                            "system_linked": {"type": "boolean"},
                            "classification": {"type": "keyword"},
                            "confidence_level": {"type": "keyword"},
                            "file_path": {"type": "text"},
                            "alert_source": {"type": "keyword"},
                            "rule_name": {"type": "keyword"},
                            "finding_kind": {"type": "keyword"},
                            "correlation_rule_id": {"type": "keyword"},
                            "signal_ids": {"type": "keyword"},
                            "correlation_signal_rule_ids": {"type": "keyword"},
                            "correlation_entity_field": {"type": "keyword"},
                            "correlation_entity_value": {"type": "keyword"},
                            "correlation_first_seen": {"type": "long"},
                            "correlation_last_seen": {"type": "long"},
                        }
                    },
                }
            },
        )
    except Exception:
        logger.debug("Could not extend findings mapping for SentinelOne fields", exc_info=True)
    mark_es_ready(es, "findings", FINDINGS_INDEX_PHYSICAL)


def bulk_upsert_findings(es, docs: list[dict[str, Any]]) -> tuple[int, int]:
    """Bulk index findings with deterministic ids. Returns (success_count, error_count)."""
    if not docs:
        return 0, 0

    actions = []
    for doc in docs:
        doc_id = doc.pop("_id", None)
        if not doc_id:
            doc_id = compute_finding_doc_id(
                doc.get("case_name", ""),
                doc.get("unmapped", {}).get("rule_id", ""),
                doc.get("unmapped", {}).get("source_index", "evtx"),
                doc.get("unmapped", {}).get("source_doc_id", ""),
            )
        actions.append(
            {
                "_index": FINDINGS_INDEX_ALIAS,
                "_id": doc_id,
                "_source": doc,
            }
        )

    success, errors = helpers.bulk(es, actions, raise_on_error=False, stats_only=False)
    error_count = len(errors) if isinstance(errors, list) else 0
    return int(success), error_count
