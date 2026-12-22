#!/usr/bin/env python3
"""Elasticsearch uploader for NTFS $LogFile OCSF records (index ``logfile``)."""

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

from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..stream_index import index_action_stream, iter_text_lines, run_command

logger = logging.getLogger(__name__)


class LogFileParser(BaseParser):
    """Parser for NTFS $LogFile → Elasticsearch index ``logfile``."""

    INDEX_NAME = "logfile"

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
                    "class_uid": {"type": "integer"},
                    "type_uid": {"type": "long"},
                    "activity_id": {"type": "integer"},
                    "category_uid": {"type": "integer"},
                    "severity_id": {"type": "integer"},
                    "time": {"type": "long"},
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
                            "created_time": {"type": "long"},
                            "modified_time": {"type": "long"},
                            "accessed_time": {"type": "long"},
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
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                    "reference_number": {"type": "keyword"},
                }
            }
        }

    def iter_actions(self, data, case_name: str, system_name: str):
        """Yield one bulk action per JSONL line."""
        for line in iter_text_lines(data):
            record = json.loads(line)
            doc = dict(record)
            doc["type"] = "logfile"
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
            if "device" not in doc:
                doc["device"] = {}
            if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                doc["device"]["name"] = system_name or "unknown"
            unmapped = doc.get("unmapped") or {}
            ref = unmapped.get("reference_number")
            if ref is not None:
                doc["reference_number"] = ref
            yield {"_index": self.INDEX_NAME, "_source": doc}

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        """Prepare bulk index actions from OCSF JSONL (logfile.py --ocsf)."""
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_file: Path) -> ParserResult:
        """Execute logfile.py --ocsf and upload to Elasticsearch."""
        try:
            with tempfile.NamedTemporaryFile(
                suffix=".jsonl", mode="w", delete=False, encoding="utf-8"
            ) as temp_output:
                temp_path = temp_output.name
            cmd = [
                sys.executable,
                str(self.current_dir / "logfile.py"),
                "--ocsf",
                "-f",
                str(input_file),
                "-o",
                temp_path,
            ]
            try:
                run_command(cmd)
                case_name, system_name = extract_case_system_from_paths(input_file, output_file)
                with open(temp_path, encoding="utf-8") as handle:
                    success, stats = self.process_to_elasticsearch(
                        handle, case_name, system_name, from_string=True
                    )
                return ParserResult(success=success, output_file=None, parsed_data=stats)
            except subprocess.CalledProcessError as exc:
                detail = (exc.stderr or exc.stdout or "").strip() or f"exit {exc.returncode}"
                raise Exception(f"LogFile parser failed: {detail}") from exc
            finally:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass
        except Exception as exc:
            logger.error("Error in LogFile parse: %s", exc, exc_info=True)
            raise Exception(f"LogFile parser failed: {exc}") from exc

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
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)
            total_records, failed_records = index_action_stream(
                self.es, self.iter_actions(data, case_name, system_name)
            )
            if failed_records:
                logger.error("Failed to index %d LogFile documents", failed_records)
            self.create_aliases(case_name, system_name, self.INDEX_NAME)
            elapsed = perf_counter() - total_start
            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": elapsed,
                "records_per_second": (f"{total_records / elapsed:,.2f}" if elapsed > 0 else "0"),
            }
            return True, stats
        except Exception as exc:
            logger.error("LogFile ES upload failed: %s", exc, exc_info=True)
            return False, {"error": str(exc)}


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="NTFS $LogFile Elasticsearch uploader")
    parser.add_argument("input_file", help="Path to $LogFile")
    parser.add_argument("output_file", help="Path for output / system folder")
    args = parser.parse_args()
    result = LogFileParser().parse(Path(args.input_file), Path(args.output_file))
    print(result)


if __name__ == "__main__":
    main()
