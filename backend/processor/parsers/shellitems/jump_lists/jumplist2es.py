#!/usr/bin/env python3
"""Elasticsearch uploader for Windows Jump List OCSF records."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

from ...base_parser import BaseParser, ParserResult
from ...document_id import hashed_document_id
from ...path_context import extract_case_system_from_paths
from ...stream_index import index_action_stream, iter_text_lines, run_command

logger = logging.getLogger(__name__)

# Folder that contains the ``processor`` package (``backend/`` in CI, ``/app`` in Docker).
_BACKEND_ROOT = Path(__file__).resolve().parents[4]
_JUMPLIST_MODULE = "processor.parsers.shellitems.jump_lists.jumplist"


def build_command(input_file: Path, out_path: str | Path) -> tuple[list[str], Path]:
    """Build the Jump List child argv and the cwd for ``python -m`` launch.

    Returns ``(cmd, backend_root)`` so callers can pass ``cwd=backend_root`` to
    ``run_command``. Launching ``jumplist.py`` by file path is not supported:
    relative imports require the package parent on ``sys.path`` via ``-m``.
    """
    cmd = [
        sys.executable,
        "-m",
        _JUMPLIST_MODULE,
        str(Path(input_file).resolve()),
        "-o",
        "jsonl",
        "--out-file",
        str(Path(out_path).resolve()),
    ]
    return cmd, _BACKEND_ROOT


class JumpListParser(BaseParser):
    """Parser for Windows Jump Lists → Elasticsearch index ``jumplist``."""

    INDEX_NAME = "jumplist"

    def __init__(self) -> None:
        super().__init__()
        self.current_dir = Path(__file__).parent.absolute()

    def get_index_mapping(self) -> dict:
        return {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "type": {"type": "keyword"},
                    "case_name": {"type": "keyword"},
                    "system_name": {"type": "keyword"},
                    "type_uid": {"type": "integer"},
                    "time": {"type": "date"},
                    "class_uid": {"type": "integer"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "device": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "type_id": {"type": "integer"},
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
                            "type_id": {"type": "integer"},
                            "size": {"type": "long"},
                            "created_time": {"type": "date"},
                            "modified_time": {"type": "date"},
                            "accessed_time": {"type": "date"},
                            "ext": {"type": "keyword"},
                        }
                    },
                    "actor": {
                        "properties": {"user": {"properties": {"name": {"type": "keyword"}}}}
                    },
                    "unmapped": {
                        "properties": {
                            "app_id": {"type": "keyword"},
                            "app_name": {"type": "keyword"},
                            "jumplist_type": {"type": "keyword"},
                            "category": {"type": "keyword"},
                            "category_type": {"type": "integer"},
                            "entry_number": {"type": "integer"},
                            "access_count": {"type": "integer"},
                            "pinned": {"type": "boolean"},
                            "destlist_hostname": {"type": "keyword"},
                            "destlist_path": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "droid_volume_id": {"type": "keyword"},
                            "droid_file_id": {"type": "keyword"},
                            "birth_droid_volume_id": {"type": "keyword"},
                            "birth_droid_file_id": {"type": "keyword"},
                            "shell_type": {"type": "keyword"},
                            "navigation_path": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "mft_entry": {"type": "long"},
                            "mft_sequence": {"type": "long"},
                            "mft_reference": {"type": "keyword"},
                            "source_path": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "arguments": {"type": "text"},
                            "working_directory": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "relative_path": {"type": "text"},
                            "local_base_path": {"type": "text"},
                            "network_share_name": {"type": "keyword"},
                            "volume_serial": {"type": "keyword"},
                            "volume_label": {"type": "keyword"},
                            "tracker_machine_id": {"type": "keyword"},
                            "timestamp_source": {"type": "keyword"},
                            "content_sha256": {"type": "keyword"},
                            "parse_warnings": {"type": "keyword"},
                            "shell_item_created_time": {"type": "date"},
                            "shell_item_modified_time": {"type": "date"},
                            "shell_item_accessed_time": {"type": "date"},
                            "shell_item_segments": {"type": "object", "enabled": True},
                            "link_flags": {"type": "object", "enabled": True},
                        }
                    },
                }
            }
        }

    def jumplist_document_id(
        self,
        case_name: str,
        system_name: str,
        record: dict,
    ) -> str:
        """Stable Elasticsearch ``_id`` so re-parsing upserts instead of duplicating.

        Follows the hashed identity convention used by other multi-record
        artifact uploaders (same spirit as LNK ``content_sha256`` dedupe).
        """
        unmapped = record.get("unmapped") or {}
        return hashed_document_id(
            case_name,
            system_name,
            unmapped.get("source_path") or "",
            unmapped.get("jumplist_type") or "",
            unmapped.get("entry_number"),
            unmapped.get("content_sha256") or "",
            (record.get("file") or {}).get("path") or "",
        )

    def iter_actions(self, data, case_name: str, system_name: str):
        for line in iter_text_lines(data):
            try:
                record = json.loads(line)
                timestamp = record.get("time", 0)
                if timestamp and timestamp > 0:
                    dt = datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc)
                    record["@timestamp"] = dt.isoformat()
                else:
                    record["@timestamp"] = datetime.now(timezone.utc).isoformat()

                record["type"] = "jumplist"
                record["case_name"] = case_name
                record["system_name"] = system_name

                file_obj = record.get("file") or {}
                for date_field in ("created_time", "modified_time", "accessed_time"):
                    if date_field in file_obj and isinstance(file_obj[date_field], (int, float)):
                        if file_obj[date_field] > 0:
                            file_obj[date_field] = datetime.fromtimestamp(
                                file_obj[date_field] / 1000, tz=timezone.utc
                            ).isoformat()
                        else:
                            file_obj.pop(date_field, None)
                record["file"] = file_obj

                unmapped = record.get("unmapped") or {}
                for date_field in (
                    "shell_item_created_time",
                    "shell_item_modified_time",
                    "shell_item_accessed_time",
                ):
                    if date_field in unmapped and isinstance(unmapped[date_field], (int, float)):
                        if unmapped[date_field] > 0:
                            unmapped[date_field] = datetime.fromtimestamp(
                                unmapped[date_field] / 1000, tz=timezone.utc
                            ).isoformat()
                        else:
                            unmapped.pop(date_field, None)
                record["unmapped"] = unmapped

                doc_id = self.jumplist_document_id(case_name, system_name, record)
                yield {
                    "_index": self.INDEX_NAME,
                    "_id": doc_id,
                    "_source": record,
                }
            except json.JSONDecodeError as exc:
                logger.error("Error parsing JSON line: %s", exc)
            except Exception as exc:
                logger.error("Error processing Jump List record: %s", exc)

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        try:
            with tempfile.NamedTemporaryFile(
                suffix=".jsonl", mode="w", delete=False, encoding="utf-8"
            ) as temp_output:
                temp_path = temp_output.name

            cmd, backend_root = build_command(input_file, temp_path)
            try:
                run_command(cmd, cwd=backend_root)

                case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
                with open(temp_path, encoding="utf-8") as handle:
                    success, stats = self.process_to_elasticsearch(
                        handle, case_name, system_name, from_string=True
                    )
                return ParserResult(success=success, output_file=None, parsed_data=stats)
            except subprocess.CalledProcessError as exc:
                detail = (exc.stderr or exc.stdout or "").strip() or f"exit {exc.returncode}"
                raise Exception(f"Jump List parser failed: {detail}") from exc
            finally:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
        except Exception as exc:
            logger.error("Error in Jump List parse: %s", exc, exc_info=True)
            # CalledProcessError path already prefixes the message once.
            if str(exc).startswith("Jump List parser failed:"):
                raise
            raise Exception(f"Jump List parser failed: {exc}") from exc

    def process_to_elasticsearch(
        self,
        data: str,
        case_name: str,
        system_name: str,
        from_string: bool = False,
    ) -> tuple[bool, dict]:
        del from_string
        total_start = perf_counter()
        try:
            mapping = self.get_index_mapping()
            logger.info("Creating/updating index '%s' with mapping", self.INDEX_NAME)
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)

            total_records, failed_records = index_action_stream(
                self.es, self.iter_actions(data, case_name, system_name)
            )

            self.create_aliases(case_name, system_name, self.INDEX_NAME)
            elapsed = perf_counter() - total_start
            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "elapsed_seconds": elapsed,
            }
            return True, stats
        except Exception as exc:
            logger.error("Jump List ES upload failed: %s", exc, exc_info=True)
            return False, {"error": str(exc)}
