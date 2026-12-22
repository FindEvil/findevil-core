"""Elasticsearch uploader for MpEngineDb OCSF records."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from ...base_parser import BaseParser, ParserResult
from ...document_id import ES_ID_MAX_BYTES, hashed_document_id
from ...path_context import extract_case_system_from_paths
from .mpenginedb import parse_mpenginedb

logger = logging.getLogger(__name__)


class MpEngineDbParser(BaseParser):
    """Parse mpenginedb.db into the ``mpenginedb`` index."""

    INDEX_NAME = "mpenginedb"

    def get_index_mapping(self) -> dict:
        keyword = {"type": "keyword"}
        text_kw = {"type": "text", "fields": {"keyword": keyword}}
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": keyword,
                    "case_name": keyword,
                    "system_name": keyword,
                    "class_uid": {"type": "integer"},
                    "type_uid": {"type": "long"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "status_id": {"type": "integer"},
                    "time": {"type": "long"},
                    "message": text_kw,
                    "is_alert": {"type": "boolean"},
                    "finding_info": {
                        "properties": {
                            "uid": keyword,
                            "title": text_kw,
                        }
                    },
                    "file": {
                        "properties": {
                            "name": text_kw,
                            "path": text_kw,
                            "type_id": {"type": "integer"},
                            "hashes": {
                                "properties": {
                                    "algorithm_id": {"type": "integer"},
                                    "algorithm": keyword,
                                    "value": keyword,
                                }
                            },
                        }
                    },
                    "process": {
                        "properties": {
                            "name": text_kw,
                            "pid": {"type": "long"},
                            "cmd_line": text_kw,
                            "created_time": {"type": "long"},
                            "file": {
                                "properties": {
                                    "name": text_kw,
                                    "path": text_kw,
                                }
                            },
                        }
                    },
                    "device": {
                        "properties": {
                            "name": text_kw,
                            "type_id": {"type": "integer"},
                        }
                    },
                    "metadata": {"type": "object", "enabled": True},
                    "unmapped": {
                        "properties": {
                            "record_kind": keyword,
                            "source_table": keyword,
                            "provenance": keyword,
                            "technique_id": keyword,
                            "rule_id": keyword,
                            "asr_rule_id": keyword,
                            "mft_entry": keyword,
                            "volume_serial": keyword,
                            "next_usn": keyword,
                            "usn": keyword,
                            "artifact_path": keyword,
                            "db_sha16": keyword,
                            "time_invalid": {"type": "boolean"},
                            "text_truncated": {"type": "boolean"},
                            "row_id": {"type": "long"},
                            "row_key": keyword,
                            "insert_time_raw": {"type": "long"},
                            "instance_time_raw": {"type": "long"},
                            "expire_time_raw": {"type": "long"},
                            "mft_sequence": {"type": "integer"},
                            "crc": {"type": "long"},
                        }
                    },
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
            doc["type"] = "mpenginedb"
            doc["case_name"] = case_name
            doc["system_name"] = system_name
            time_ms = doc.get("time")
            if time_ms:
                try:
                    ts_ms = int(time_ms)
                    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                    doc["@timestamp"] = dt.isoformat()
                except (ValueError, TypeError, OSError):
                    doc.pop("time", None)
                    doc.setdefault("unmapped", {})["time_invalid"] = True
            device = doc.setdefault("device", {})
            if not device.get("name") or device.get("name") == "unknown":
                device["name"] = system_name or "unknown"
            unmapped = doc.get("unmapped") or {}
            row_identity = unmapped.get("row_id")
            if row_identity is None:
                row_identity = unmapped.get("row_key")
            doc_id = hashed_document_id(
                case_name,
                system_name,
                unmapped.get("db_sha16") or "",
                unmapped.get("source_table") or "",
                row_identity,
                unmapped.get("record_kind") or "",
            )
            if len(doc_id.encode("utf-8")) > ES_ID_MAX_BYTES:
                logger.error("MpEngineDb document id exceeds %s bytes", ES_ID_MAX_BYTES)
                continue
            actions.append({"_index": self.INDEX_NAME, "_id": doc_id, "_source": doc})
        return actions

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        try:
            outcome = parse_mpenginedb(input_file)
        except Exception as exc:
            logger.error("MpEngineDb parse failed: %s", exc, exc_info=True)
            return ParserResult(
                success=False,
                error=f"MpEngineDb parser failed: {exc}",
                parsed_data={"records": 0},
            )
        if outcome.error:
            stats = dict(outcome.stats)
            stats["records"] = 0
            return ParserResult(success=False, error=outcome.error, parsed_data=stats)
        if not outcome.records:
            stats = dict(outcome.stats)
            stats["total_records"] = 0
            stats["failed_records"] = 0
            return ParserResult(success=True, output_file=None, parsed_data=stats)
        try:
            data = "\n".join(json.dumps(record, ensure_ascii=False) for record in outcome.records)
            case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
            success, es_stats = self.process_to_elasticsearch(
                data,
                case_name,
                system_name,
                from_string=True,
            )
        except Exception as exc:
            logger.error("MpEngineDb indexing failed: %s", exc, exc_info=True)
            return ParserResult(
                success=False,
                error=f"MpEngineDb parser failed: {exc}",
                parsed_data=dict(outcome.stats),
            )
        merged = {**outcome.stats, **es_stats}
        if not success:
            reason = ""
            if isinstance(es_stats, dict):
                reason = str(es_stats.get("error") or "")
            return ParserResult(
                success=False,
                error=reason or "MpEngineDb Elasticsearch indexing failed",
                parsed_data=merged,
            )
        return ParserResult(success=True, output_file=None, parsed_data=merged)
