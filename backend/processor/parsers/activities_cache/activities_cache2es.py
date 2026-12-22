"""Elasticsearch uploader for Activities cache OCSF records."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from .activities_cache import records_from_path

logger = logging.getLogger(__name__)


class ActivitiesCacheParser(BaseParser):
    """Parse ActivitiesCache.db into the ``activities_cache`` index."""

    INDEX_NAME = "activities_cache"

    def get_index_mapping(self) -> dict:
        return {
            "mappings": {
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
                    "time": {"type": "long"},
                    "process": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                        }
                    },
                    "file": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "path": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                        }
                    },
                    "actor": {"type": "object", "enabled": True},
                    "device": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "type_id": {"type": "integer"},
                        }
                    },
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                }
            }
        }

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        actions: list[dict] = []
        for line in data.splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            doc = dict(record)
            doc["type"] = "activities_cache"
            doc["case_name"] = case_name
            doc["system_name"] = system_name
            time_ms = doc.get("time")
            if not time_ms:
                continue
            try:
                ts_ms = int(time_ms)
                dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                doc["@timestamp"] = dt.isoformat()
            except (ValueError, TypeError, OSError):
                continue
            device = doc.setdefault("device", {})
            if not device.get("name") or device.get("name") == "unknown":
                device["name"] = system_name or "unknown"
            unmapped = doc.get("unmapped") or {}
            path = (doc.get("file") or {}).get("path") or ""
            process_name = (doc.get("process") or {}).get("name") or ""
            doc_id = "|".join(
                [
                    case_name,
                    system_name,
                    str(unmapped.get("source_table") or ""),
                    str(unmapped.get("activity_id") or ""),
                    str(unmapped.get("record_kind") or ""),
                    str(path or process_name),
                    str(doc.get("time")),
                ]
            )
            actions.append({"_index": self.INDEX_NAME, "_id": doc_id, "_source": doc})
        return actions

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        try:
            records = records_from_path(input_file)
            data = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
            case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
            success, stats = self.process_to_elasticsearch(
                data,
                case_name,
                system_name,
                from_string=True,
            )
            return ParserResult(success=success, output_file=None, parsed_data=stats)
        except Exception as exc:
            logger.error("Activities cache parse failed: %s", exc, exc_info=True)
            raise Exception(f"Activities cache parser failed: {exc}") from exc
