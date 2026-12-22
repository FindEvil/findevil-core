"""Elasticsearch uploader entry point for the SRUM parser (srum2es)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Iterator

from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..stream_index import index_action_stream
from .srum import record_to_ocsf, run_srum_parse

logger = logging.getLogger(__name__)

# Explicit numeric/keyword types under unmapped.srum so byte/cycle counts stay
# sortable (Plan A: not stored as text). Keys cover SRUM 2/5 + 3/5 + db_state.
_SRUM_UNMAPPED_MAPPING: dict[str, Any] = {
    "srum_table": {"type": "keyword"},
    "timestamp": {"type": "date"},
    "app_id": {"type": "long"},
    "app_name": {
        "type": "text",
        "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
    },
    "user_id": {"type": "long"},
    "user_sid": {"type": "keyword"},
    "interface_luid": {"type": "long"},
    "l2_profile_id": {"type": "long"},
    "bytes_sent": {"type": "long"},
    "bytes_received": {"type": "long"},
    "connected_time": {"type": "long"},
    "connect_start_time": {"type": "date"},
    "foreground_cycle_time": {"type": "long"},
    "background_cycle_time": {"type": "long"},
    "face_time": {"type": "long"},
    "foreground_bytes_read": {"type": "long"},
    "foreground_bytes_written": {"type": "long"},
    "foreground_num_read_operations": {"type": "long"},
    "foreground_num_write_operations": {"type": "long"},
    "background_bytes_read": {"type": "long"},
    "background_bytes_written": {"type": "long"},
    "background_num_read_operations": {"type": "long"},
    "background_num_write_operations": {"type": "long"},
    "db_state": {"type": "keyword"},
    "source_path": {"type": "keyword", "ignore_above": 2048},
}


class SRUMParser(BaseParser):
    """Parse Windows SRUDB.dat into the ``srum`` index (OCSF Process Activity)."""

    INDEX_NAME = "srum"

    def get_index_mapping(self) -> dict:
        """Return the Elasticsearch mapping for the ``srum`` index (OCSF + unmapped.srum)."""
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
                    "actor": {
                        "properties": {
                            "user": {
                                "properties": {
                                    # SRUM emits SID only (actor.user.uid); no display name.
                                    "uid": {"type": "keyword"},
                                }
                            }
                        }
                    },
                    "process": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "file": {
                                "properties": {
                                    "path": {
                                        "type": "text",
                                        "fields": {
                                            "keyword": {
                                                "type": "keyword",
                                                "ignore_above": 2048,
                                            }
                                        },
                                    }
                                }
                            },
                        }
                    },
                    "device": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "type_id": {"type": "integer"},
                        }
                    },
                    "unmapped": {
                        "type": "object",
                        "enabled": True,
                        "properties": {
                            "srum": {
                                "type": "object",
                                "enabled": True,
                                "properties": _SRUM_UNMAPPED_MAPPING,
                            }
                        },
                    },
                    "metadata": {"type": "object", "enabled": True},
                }
            }
        }

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        # Streaming path uses iter_actions_from_outcome; keep ABC satisfied.
        del data, case_name, system_name
        return []

    def iter_actions_from_outcome(
        self,
        outcome: Any,
        case_name: str,
        system_name: str,
    ) -> Iterator[dict]:
        """Yield OCSF bulk actions one record at a time (never buffers the whole DB)."""
        for record in outcome.iter_records():
            flat = dict(record)
            # Prefer path-derived system_name when the record left it unknown.
            if not flat.get("system_name") or flat.get("system_name") == "unknown":
                flat["system_name"] = system_name
            doc = record_to_ocsf(flat)
            doc["type"] = "srum"
            doc["case_name"] = case_name
            doc["system_name"] = flat.get("system_name") or system_name
            device = doc.setdefault("device", {})
            if not device.get("name") or device.get("name") == "unknown":
                device["name"] = system_name or "unknown"
            time_ms = doc.get("time")
            if time_ms is not None:
                try:
                    dt = datetime.fromtimestamp(int(time_ms) / 1000.0, tz=timezone.utc)
                    doc["@timestamp"] = dt.isoformat().replace("+00:00", "Z")
                except (ValueError, TypeError, OSError, OverflowError):
                    pass
            elif flat.get("timestamp"):
                doc["@timestamp"] = flat["timestamp"]
            yield {"_index": self.INDEX_NAME, "_source": doc}

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
        source_path = str(input_file)
        try:
            outcome = run_srum_parse(
                input_file,
                system_name=system_name,
                source_path=source_path,
            )
        except Exception as exc:
            logger.error("SRUM parse failed: %s", exc, exc_info=True)
            return ParserResult(
                success=False,
                error=f"SRUM parser failed: {exc}",
            )

        if not outcome.ok:
            return ParserResult(
                success=False,
                error=outcome.reason or "SRUM parse failed",
                parsed_data=outcome.counters.to_dict(),
            )

        started = perf_counter()
        try:
            mapping = self.get_index_mapping()
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)
            total_records, failed_records = index_action_stream(
                self.es,
                self.iter_actions_from_outcome(outcome, case_name, system_name),
            )
            self.create_aliases(case_name, system_name, self.INDEX_NAME)
        except Exception as exc:
            try:
                outcome.close_records()
            except Exception:
                logger.debug("SRUM: close_records after index failure", exc_info=True)
            logger.error("SRUM Elasticsearch upload failed: %s", exc, exc_info=True)
            return ParserResult(
                success=False,
                error=f"SRUM Elasticsearch upload failed: {exc}",
                parsed_data=outcome.counters.to_dict(),
            )

        stats = outcome.counters.to_dict()
        stats.update(
            {
                "total_records": total_records,
                "failed_records": failed_records,
                "elapsed_seconds": perf_counter() - started,
                "indexed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
        )
        return ParserResult(
            success=True,
            output_file=None,
            parsed_data=stats,
        )
