"""ShimCache Elasticsearch helpers: deterministic ids and index mapping."""

from __future__ import annotations

from typing import Any, Dict, Mapping

from ..document_id import hashed_document_id

SHIMCACHE_INDEX = "shimcache"


def shimcache_document_id(doc: Mapping[str, Any]) -> str:
    """Stable ``_id``: case|system|source_path|hive_source|control_set|position|path."""
    unmapped = doc.get("unmapped") if isinstance(doc.get("unmapped"), dict) else {}
    control_set = doc.get("control_set")
    if control_set is None:
        control_set = unmapped.get("control_set")
    position = doc.get("position")
    if position is None:
        position = unmapped.get("position")
    path = doc.get("path")
    if path is None:
        file_obj = doc.get("file") if isinstance(doc.get("file"), dict) else {}
        path = file_obj.get("path") or unmapped.get("path")
    return hashed_document_id(
        str(doc.get("case_name") or ""),
        str(doc.get("system_name") or ""),
        str(doc.get("source_path") or ""),
        str(doc.get("hive_source") or ""),
        str(control_set or ""),
        str(position if position is not None else ""),
        str(path or ""),
    )


def get_shimcache_index_mapping() -> Dict[str, Any]:
    """Explicit mapping so hunt ``term`` / ``range`` queries stay valid."""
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
                "position": {"type": "integer"},
                "path": text_keyword,
                # File last-modified time (NTFS $SI); never an execution/run time.
                "last_modified": {"type": "date"},
                "executed": {"type": "boolean"},
                "layout": keyword,
                "control_set": keyword,
                "is_current_control_set": {"type": "boolean"},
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
                        "type_id": {"type": "integer"},
                        "modified_time": {"type": "long"},
                    }
                },
                "unmapped": {"type": "object", "enabled": True},
                "metadata": {"type": "object", "enabled": True},
            }
        }
    }


def shimcache_required_mapping_properties() -> Dict[str, Any]:
    """Hunt-required properties for ``put_mapping`` on an existing index."""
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
            "path": text_keyword,
            "last_modified": {"type": "date"},
            "control_set": {"type": "keyword"},
            "device": {
                "properties": {
                    "name": text_keyword,
                    "hostname": text_keyword,
                }
            },
        }
    }


def shimcache_required_mapping_fields() -> Dict[str, Dict[str, Any]]:
    """One put_mapping body per hunt field so a conflict cannot block the rest."""
    props = shimcache_required_mapping_properties()["properties"]
    device_props = (props.get("device") or {}).get("properties") or {}
    return {
        "@timestamp": {"properties": {"@timestamp": props["@timestamp"]}},
        "time": {"properties": {"time": props["time"]}},
        "case_name": {"properties": {"case_name": props["case_name"]}},
        "system_name": {"properties": {"system_name": props["system_name"]}},
        "path": {"properties": {"path": props["path"]}},
        "last_modified": {"properties": {"last_modified": props["last_modified"]}},
        "control_set": {"properties": {"control_set": props["control_set"]}},
        "device.name": {
            "properties": {"device": {"properties": {"name": device_props["name"]}}}
        },
        "device.hostname": {
            "properties": {
                "device": {"properties": {"hostname": device_props["hostname"]}}
            }
        },
    }
