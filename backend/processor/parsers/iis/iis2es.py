#!/usr/bin/env python3
"""Elasticsearch uploader for IIS W3C OCSF records (index ``iis``)."""

from __future__ import annotations

import itertools
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Callable

from ..base_parser import BaseParser, ParserResult
from ..document_id import ES_ID_MAX_BYTES, hashed_document_id
from ..path_context import extract_case_system_from_paths
from ..bulk_limits import bulk_chunk_size
from ..stream_index import index_action_stream, iter_text_lines
from .iis import IisStreamState, iter_iis_records

_EMPTY_SENTINEL = object()
_PROGRESS_INTERVAL = 5000

logger = logging.getLogger(__name__)

# ES|QL substring search on full IIS lines (spec v2 §5.5 / AC-9): wildcard without
# ignore_above so long query strings stay matchable.
_WILDCARD = {"type": "wildcard"}
_KEYWORD = {"type": "keyword"}
_TEXT_KW = {"type": "text", "fields": {"keyword": _KEYWORD}}


def _unmapped_iis_properties() -> dict:
    return {
        "record_kind": _KEYWORD,
        "iis": {
            "properties": {
                "log_session_uid": _KEYWORD,
                "log_file": _KEYWORD,
                "line_no": {"type": "long"},
                "date_from_header": {"type": "boolean"},
                "encoding_fallback": {"type": "boolean"},
                "user_agent_raw": _WILDCARD,
                "cs_cookie": _WILDCARD,
                "sc_substatus": _KEYWORD,
                "sc_win32_status": _KEYWORD,
                "site_id": {"type": "long"},
                "c_ip_zone": _KEYWORD,
                "line_truncated": {"type": "boolean"},
                "time_basis": _KEYWORD,
                "s_reason": _KEYWORD,
                "s_queuename": _KEYWORD,
                "s_siteid": {"type": "long"},
                "httperr_default_fields": {"type": "boolean"},
                "custom": {"type": "flattened"},
            }
        },
    }


class IisParser(BaseParser):
    """Parse IIS W3C Extended logs into the ``iis`` index."""

    INDEX_NAME = "iis"

    def __init__(self, es_client=None) -> None:
        super().__init__(es_client=es_client)
        self.current_dir = Path(__file__).parent.absolute()

    def get_index_mapping(self) -> dict:
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": _KEYWORD,
                    "case_name": _KEYWORD,
                    "system_name": _KEYWORD,
                    "tags": _KEYWORD,
                    "class_uid": {"type": "integer"},
                    "type_uid": {"type": "long"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "time": {"type": "long"},
                    "start_time": {"type": "long"},
                    "end_time": {"type": "long"},
                    "status_code": _KEYWORD,
                    "status_id": {"type": "integer"},
                    "status_detail": _WILDCARD,
                    "activity_name": _KEYWORD,
                    "raw_data": _WILDCARD,
                    "http_request": {
                        "properties": {
                            "http_method": _KEYWORD,
                            "version": _KEYWORD,
                            "user_agent": _WILDCARD,
                            "referrer": _WILDCARD,
                            "length": {"type": "long"},
                            "x_forwarded_for": _WILDCARD,
                            "url": {
                                "properties": {
                                    "path": _WILDCARD,
                                    "query_string": _WILDCARD,
                                    "hostname": _WILDCARD,
                                }
                            },
                            "http_headers": {"type": "flattened"},
                        }
                    },
                    "http_response": {
                        "properties": {
                            "code": {"type": "integer"},
                            "length": {"type": "long"},
                            "latency": {"type": "long"},
                        }
                    },
                    "src_endpoint": {
                        "properties": {
                            "ip": {"type": "ip"},
                            "port": {"type": "long"},
                        }
                    },
                    "dst_endpoint": {
                        "properties": {
                            "ip": {"type": "ip"},
                            "port": {"type": "long"},
                            "svc_name": _TEXT_KW,
                        }
                    },
                    "actor": {
                        "properties": {
                            "user": {
                                "properties": {
                                    "name": _TEXT_KW,
                                    "domain": _KEYWORD,
                                }
                            }
                        }
                    },
                    "device": {
                        "properties": {
                            "name": _TEXT_KW,
                            "hostname": _TEXT_KW,
                            "type_id": {"type": "integer"},
                        }
                    },
                    "metadata": {"type": "object", "enabled": True},
                    "unmapped": {"properties": _unmapped_iis_properties()},
                }
            }
        }

    def _action_from_record(
        self, record: dict[str, Any], case_name: str, system_name: str
    ) -> dict[str, Any]:
        doc = dict(record)
        doc["type"] = "iis"
        doc["case_name"] = case_name
        doc["system_name"] = system_name
        time_raw = doc.get("time")
        if time_raw:
            try:
                ts_ms = int(time_raw)
                if ts_ms > 0:
                    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                    doc["@timestamp"] = dt.isoformat()
            except (ValueError, TypeError, OSError):
                pass
        device = doc.setdefault("device", {})
        if not device.get("name") or device.get("name") == "unknown":
            device["name"] = system_name or "unknown"
        doc_id = doc.pop("_id", None) or doc.pop("_document_id", None)
        if not doc_id:
            unmapped = doc.get("unmapped") or {}
            iis_meta = (unmapped.get("iis") or {}) if isinstance(unmapped, dict) else {}
            doc_id = hashed_document_id(
                case_name,
                system_name,
                iis_meta.get("log_file") or "",
                iis_meta.get("line_no") or "",
                doc.get("time"),
            )
        if len(str(doc_id).encode("utf-8")) > ES_ID_MAX_BYTES:
            doc_id = hashed_document_id(doc_id)
        return {"_index": self.INDEX_NAME, "_id": doc_id, "_source": doc}

    def iter_actions(self, data, case_name: str, system_name: str):
        for line in iter_text_lines(data):
            if not line.strip():
                continue
            yield self._action_from_record(json.loads(line), case_name, system_name)

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        return list(self.iter_actions(data, case_name, system_name))

    def _iter_actions_from_records(
        self,
        records,
        case_name: str,
        system_name: str,
        *,
        progress: Callable[[int], None] | None = None,
    ):
        emitted = 0
        for record in records:
            yield self._action_from_record(record, case_name, system_name)
            if progress is not None:
                emitted += 1
                if emitted % _PROGRESS_INTERVAL == 0:
                    progress(emitted)

    def process_to_elasticsearch(
        self, data: Any, case_name: str, system_name: str, from_string: bool = False
    ) -> tuple[bool, dict]:
        """Stream bulk actions without materializing the full action list."""
        from datetime import timedelta

        total_start_time = perf_counter()
        try:
            mapping = self.get_index_mapping()
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)
            actions = self.iter_actions(data, case_name, system_name) if from_string else data
            total_records, failed = index_action_stream(
                self.es,
                actions,
                chunk_size=bulk_chunk_size(500),
            )
            self.create_aliases(case_name, system_name, self.INDEX_NAME)
            total_time = perf_counter() - total_start_time
            failed_count = failed if isinstance(failed, int) else 0
            stats = {
                "total_records": total_records,
                "failed_records": failed_count,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records / total_time:,.2f}"
                if total_time > 0
                else "0.00",
            }
            return True, stats
        except Exception as exc:
            error_msg = (
                f"Error processing to Elasticsearch after "
                f"{timedelta(seconds=perf_counter() - total_start_time)}: {exc}"
            )
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def parse(
        self,
        input_file: Path,
        output_file: Path,
        progress: Callable[[int], None] | None = None,
    ) -> ParserResult:
        try:
            case_name, system_name = extract_case_system_from_paths(input_file, output_file)
            state = IisStreamState()
            record_iter = iter_iis_records(
                input_file,
                system_name=system_name,
                case_name=case_name,
                state=state,
            )
            first = next(record_iter, _EMPTY_SENTINEL)
            if first is _EMPTY_SENTINEL and state.unsupported_reason:
                stats = dict(state.counters.as_dict())
                stats["unsupported_reason"] = state.unsupported_reason
                stats["parse_status"] = "UNSUPPORTED"
                stats["total_records"] = 0
                stats["failed_records"] = 0
                return ParserResult(success=True, output_file=None, parsed_data=stats)

            stream = (
                iter(()) if first is _EMPTY_SENTINEL else itertools.chain((first,), record_iter)
            )
            t0 = perf_counter()
            success, es_stats = self.process_to_elasticsearch(
                self._iter_actions_from_records(
                    stream,
                    case_name,
                    system_name,
                    progress=progress,
                ),
                case_name,
                system_name,
                from_string=False,
            )
            stats = dict(state.counters.as_dict())
            if state.warnings:
                stats["warnings"] = state.warnings
            stats.update(es_stats or {})
            stats["parse_seconds"] = perf_counter() - t0
            if progress is not None:
                progress(int(stats.get("total_records", 0) or 0))
            return ParserResult(success=success, output_file=None, parsed_data=stats)
        except Exception as exc:
            logger.error("IIS parse failed: %s", exc, exc_info=True)
            raise Exception(f"IIS parser failed: {exc}") from exc
