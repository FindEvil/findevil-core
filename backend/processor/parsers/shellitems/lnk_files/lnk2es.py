#!/usr/bin/env python3
"""Elasticsearch uploader for Windows LNK (Shell Link) OCSF records."""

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
from ...path_context import extract_case_system_from_paths
from ...stream_index import index_action_stream, iter_text_lines, run_command

logger = logging.getLogger(__name__)


class LnkParser(BaseParser):
    """Parser for Windows Shell Link (.lnk) files → Elasticsearch index `lnk`."""

    INDEX_NAME = "lnk"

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
                            "source_mft_entry": {"type": "long"},
                            "source_mft_sequence": {"type": "long"},
                            "source_mft_reference": {"type": "keyword"},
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
                            "has_extension_blocks": {"type": "boolean"},
                            "miscellaneous": {"type": "keyword"},
                            "shell_item_created_time": {"type": "date"},
                            "shell_item_modified_time": {"type": "date"},
                            "shell_item_accessed_time": {"type": "date"},
                            "shell_item_segments": {"type": "object", "enabled": True},
                            "link_flags": {"type": "object", "enabled": True},
                            "parse_warnings": {"type": "keyword"},
                            "content_sha256": {"type": "keyword"},
                            "recovered_from_mft_resident": {"type": "boolean"},
                            "recovery_source": {"type": "keyword"},
                            "IsDeleted": {"type": "keyword"},
                            "is_deleted": {"type": "boolean"},
                        }
                    },
                }
            }
        }

    _MFT_DELETE_BATCH_SIZE = 100

    @staticmethod
    def _coerce_bool(raw: Any) -> bool | None:
        if raw is None:
            return None
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("true", "1", "yes")

    def _lookup_mft_is_deleted(
        self,
        *,
        case_name: str,
        system_name: str,
        reference_number: str,
    ) -> bool | None:
        """Best-effort MFT IsDeleted for a source MFT reference. None if unknown."""
        ref = (reference_number or "").strip()
        if not ref:
            return None
        try:
            body = {
                "size": 1,
                "query": {
                    "bool": {
                        "filter": [
                            {"term": {"case_name": case_name}},
                            {"term": {"system_name": system_name}},
                        ],
                        "should": [
                            {"term": {"reference_number": ref}},
                            {"term": {"unmapped.reference_number.keyword": ref}},
                            {"term": {"unmapped.mft_reference.keyword": ref}},
                        ],
                        "minimum_should_match": 1,
                    }
                },
                "_source": ["unmapped.IsDeleted", "IsDeleted"],
            }
            resp = self.es.search(index="mft", body=body, ignore_unavailable=True)
            hits = (resp.get("hits") or {}).get("hits") or []
            if not hits:
                return None
            src = hits[0].get("_source") or {}
            um = src.get("unmapped") or {}
            return self._coerce_bool(um.get("IsDeleted", src.get("IsDeleted")))
        except Exception as exc:
            logger.debug("MFT IsDeleted lookup failed for %s: %s", ref, exc)
            return None

    def _batch_lookup_mft_is_deleted(
        self,
        *,
        case_name: str,
        system_name: str,
        reference_numbers: list[str],
    ) -> dict[str, bool]:
        """Batch-lookup MFT IsDeleted flags for up to 100 unique references per ES query."""
        unique_refs = list(dict.fromkeys(r.strip() for r in reference_numbers if r and r.strip()))
        if not unique_refs:
            return {}
        resolved: dict[str, bool] = {}
        for i in range(0, len(unique_refs), self._MFT_DELETE_BATCH_SIZE):
            batch = unique_refs[i : i + self._MFT_DELETE_BATCH_SIZE]
            try:
                body = {
                    "size": min(len(batch) * 2, 500),
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"case_name": case_name}},
                                {"term": {"system_name": system_name}},
                            ],
                            "should": [
                                {"terms": {"reference_number": batch}},
                                {"terms": {"unmapped.reference_number.keyword": batch}},
                                {"terms": {"unmapped.mft_reference.keyword": batch}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                    "_source": [
                        "reference_number",
                        "unmapped.reference_number",
                        "unmapped.mft_reference",
                        "unmapped.IsDeleted",
                        "IsDeleted",
                    ],
                }
                resp = self.es.search(index="mft", body=body, ignore_unavailable=True)
                for hit in (resp.get("hits") or {}).get("hits") or []:
                    src = hit.get("_source") or {}
                    um = src.get("unmapped") or {}
                    flag = self._coerce_bool(um.get("IsDeleted", src.get("IsDeleted")))
                    if flag is None:
                        continue
                    for candidate in (
                        src.get("reference_number"),
                        um.get("reference_number"),
                        um.get("mft_reference"),
                    ):
                        if isinstance(candidate, str) and candidate.strip():
                            resolved.setdefault(candidate.strip(), flag)
            except Exception as exc:
                logger.debug("Batch MFT IsDeleted lookup failed: %s", exc)
        return resolved

    def _flush_lnk_chunk(
        self,
        chunk: list[dict],
        *,
        case_name: str,
        system_name: str,
    ):
        refs: list[str] = []
        for record in chunk:
            unmapped = record.get("unmapped") or {}
            if unmapped.get("recovered_from_mft_resident") and "is_deleted" not in unmapped:
                ref = str(
                    unmapped.get("source_mft_reference") or unmapped.get("mft_reference") or ""
                ).strip()
                if ref:
                    refs.append(ref)

        deleted_by_ref = (
            self._batch_lookup_mft_is_deleted(
                case_name=case_name,
                system_name=system_name,
                reference_numbers=refs,
            )
            if refs
            else {}
        )
        for record in chunk:
            unmapped = record.get("unmapped") or {}
            if unmapped.get("recovered_from_mft_resident") and "is_deleted" not in unmapped:
                ref = str(
                    unmapped.get("source_mft_reference") or unmapped.get("mft_reference") or ""
                ).strip()
                deleted = deleted_by_ref.get(ref)
                if deleted is not None:
                    unmapped["is_deleted"] = deleted
                    unmapped["IsDeleted"] = "true" if deleted else "false"
            record["unmapped"] = unmapped
            yield {"_index": self.INDEX_NAME, "_source": record}

    def iter_actions(self, data, case_name: str, system_name: str):
        chunk: list[dict] = []
        for line in iter_text_lines(data):
            try:
                record = json.loads(line)
                timestamp = record.get("time", 0)
                if timestamp and timestamp > 0:
                    dt = datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc)
                    record["@timestamp"] = dt.isoformat()
                else:
                    record["@timestamp"] = datetime.now(timezone.utc).isoformat()

                record["type"] = "lnk"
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
                chunk.append(record)
                if len(chunk) >= self._MFT_DELETE_BATCH_SIZE:
                    yield from self._flush_lnk_chunk(
                        chunk, case_name=case_name, system_name=system_name
                    )
                    chunk = []
            except json.JSONDecodeError as exc:
                logger.error("Error parsing JSON line: %s", exc)
            except Exception as exc:
                logger.error("Error processing LNK record: %s", exc)
        if chunk:
            yield from self._flush_lnk_chunk(chunk, case_name=case_name, system_name=system_name)

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        try:
            with tempfile.NamedTemporaryFile(
                suffix=".jsonl", mode="w", delete=False, encoding="utf-8"
            ) as temp_output:
                temp_path = temp_output.name

            cmd = [
                sys.executable,
                str(self.current_dir / "lnk.py"),
                str(input_file),
                "-o",
                "jsonl",
                "--out-file",
                temp_path,
            ]
            try:
                run_command(cmd)

                case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
                with open(temp_path, encoding="utf-8") as handle:
                    success, stats = self.process_to_elasticsearch(
                        handle, case_name, system_name, from_string=True
                    )
                return ParserResult(success=success, output_file=None, parsed_data=stats)
            except subprocess.CalledProcessError as exc:
                detail = (exc.stderr or exc.stdout or "").strip() or f"exit {exc.returncode}"
                raise Exception(f"LNK parser failed: {detail}") from exc
            finally:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
        except Exception as exc:
            logger.error("Error in LNK parse: %s", exc, exc_info=True)
            raise Exception(f"LNK parser failed: {exc}") from exc

    def process_to_elasticsearch(
        self,
        data: str,
        case_name: str,
        system_name: str,
        from_string: bool = False,
    ) -> tuple[bool, dict]:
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
            logger.error("LNK ES upload failed: %s", exc, exc_info=True)
            return False, {"error": str(exc)}
