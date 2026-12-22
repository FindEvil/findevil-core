"""Amcache Elasticsearch helpers: deterministic ids and index mapping (ticket 2)."""

from __future__ import annotations

from typing import Any, Dict, Mapping

from ..document_id import hashed_document_id

AMCACHE_INDEX = "amcache"


def amcache_document_id(doc: Mapping[str, Any]) -> str:
    """Stable ``_id`` per A2: hash of case|system|source_path|hive_source|kind|key_path."""
    unmapped = doc.get("unmapped") if isinstance(doc.get("unmapped"), dict) else {}
    return hashed_document_id(
        str(doc.get("case_name") or ""),
        str(doc.get("system_name") or ""),
        str(doc.get("source_path") or ""),
        str(doc.get("hive_source") or ""),
        str(unmapped.get("entry_kind") or ""),
        str(unmapped.get("key_path") or ""),
    )


def get_amcache_index_mapping() -> Dict[str, Any]:
    """Explicit mapping so hunt ``term`` / ``range`` queries stay valid (A3)."""
    keyword = {"type": "keyword"}
    text_keyword = {
        "type": "text",
        "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}},
    }
    return {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "time": {"type": "long"},
                "type": keyword,
                "case_name": keyword,
                "system_name": keyword,
                "source_path": keyword,
                "hive_source": keyword,
                "recovered_from_logs": {"type": "boolean"},
                "class_uid": {"type": "integer"},
                "type_uid": {"type": "long"},
                "activity_id": {"type": "integer"},
                "category_uid": {"type": "integer"},
                "severity_id": {"type": "integer"},
                "query_result_id": {"type": "integer"},
                "device": {
                    "properties": {
                        "name": text_keyword,
                        "hostname": text_keyword,
                        "type_id": {"type": "integer"},
                    }
                },
                "file": {
                    "properties": {
                        "name": text_keyword,
                        "path": text_keyword,
                        "size": {"type": "long"},
                        "version": text_keyword,
                        "company_name": text_keyword,
                        "type_id": {"type": "integer"},
                        "hashes": {
                            "type": "nested",
                            "properties": {
                                "algorithm_id": {"type": "integer"},
                                "algorithm": keyword,
                                "value": keyword,
                            },
                        },
                    }
                },
                "package": {
                    "properties": {
                        "name": text_keyword,
                        "version": text_keyword,
                        "vendor_name": text_keyword,
                    }
                },
                "unmapped": {"type": "object", "enabled": True},
                "metadata": {"type": "object", "enabled": True},
            }
        }
    }


def amcache_required_mapping_properties() -> Dict[str, Any]:
    """Hunt-required properties for ``put_mapping`` on an existing index (A3).

    Registry-style subset only: ``term`` on ``device.*.keyword`` and ``range`` on
    ``@timestamp`` / ``time``, plus tenant filter fields. Nested ``file.hashes``
    and the rest of the create mapping are omitted so one type conflict cannot
    abort the whole ensure.
    """
    text_keyword = {
        "type": "text",
        "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}},
    }
    return {
        "properties": {
            "@timestamp": {"type": "date"},
            "time": {"type": "long"},
            "case_name": {"type": "keyword"},
            "system_name": {"type": "keyword"},
            "device": {
                "properties": {
                    "name": text_keyword,
                    "hostname": text_keyword,
                }
            },
        }
    }


def amcache_required_mapping_fields() -> Dict[str, Dict[str, Any]]:
    """One put_mapping body per hunt field so a conflict cannot block the rest."""
    props = amcache_required_mapping_properties()["properties"]
    device_props = (props.get("device") or {}).get("properties") or {}
    return {
        "@timestamp": {"properties": {"@timestamp": props["@timestamp"]}},
        "time": {"properties": {"time": props["time"]}},
        "case_name": {"properties": {"case_name": props["case_name"]}},
        "system_name": {"properties": {"system_name": props["system_name"]}},
        "device.name": {"properties": {"device": {"properties": {"name": device_props["name"]}}}},
        "device.hostname": {
            "properties": {"device": {"properties": {"hostname": device_props["hostname"]}}}
        },
    }
