#!/usr/bin/env python3
import json
import logging
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter
from typing import Dict, List

from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..stream_index import index_action_stream, iter_text_lines, run_command

logger = logging.getLogger(__name__)


class USNParser(BaseParser):
    """USN Journal-specific parser implementation (OCSF 1.7.0 File System Activity)."""

    INDEX_NAME = "usnjrnl"

    def __init__(self):
        super().__init__()

    def get_index_mapping(self) -> Dict:
        """Return the Elasticsearch mapping for USN index (OCSF structure)."""
        from .path_enrichment import merge_path_fields_into_mapping

        mapping: Dict = {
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
                    "time": {"type": "long"},
                    "file": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "path": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "type_id": {"type": "integer"},
                        }
                    },
                    "device": {
                        "properties": {
                            "name": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "type_id": {"type": "integer"},
                        }
                    },
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                    "reference_number": {"type": "keyword"},
                },
            }
        }
        merge_path_fields_into_mapping(mapping)
        return mapping

    def create_index_if_not_exists(self, index_name: str, mapping: Dict) -> None:
        """Create index if missing; additive put_mapping when it already exists."""
        from ..es_index_settings import apply_default_index_settings
        from ..search_blob import merge_search_blob_mapping
        from .path_enrichment import ensure_usnjrnl_path_mapping

        merge_search_blob_mapping(mapping)
        apply_default_index_settings(index_name, mapping)
        try:
            if not self.es.indices.exists(index=index_name):
                self.es.indices.create(index=index_name, body=mapping)
                logger.info("Created index '%s'", index_name)
            else:
                # Amendment 4: existing usnjrnl indices need additive path fields.
                ensure_usnjrnl_path_mapping(self.es)
        except Exception as e:
            logger.error("USN index setup failed: %s", e)
            raise

    def iter_actions(self, data, case_name: str, system_name: str):
        """Yield one bulk action per JSONL line. Does not build the full list."""
        try:
            for line in iter_text_lines(data):
                record = json.loads(line)
                doc = dict(record)
                doc["type"] = "usnjrnl"
                doc["case_name"] = case_name
                doc["system_name"] = system_name
                if "time" in doc and doc["time"]:
                    try:
                        ts_ms = int(doc["time"])
                        dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                        doc["@timestamp"] = dt.isoformat()
                    except (ValueError, TypeError, OSError):
                        doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                else:
                    doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                if "device" not in doc:
                    doc["device"] = {}
                if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                    doc["device"]["name"] = system_name or "unknown"
                unmapped = doc.get("unmapped") or {}
                ref = unmapped.get("reference_number")
                if ref is not None:
                    doc["reference_number"] = ref
                yield {"_index": self.INDEX_NAME, "_source": doc}
        except Exception as e:
            logger.error(f"Error preparing actions: {e}", exc_info=True)
            raise Exception(f"Failed to prepare USN records: {str(e)}") from e

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> List[Dict]:
        """Prepare bulk index actions from OCSF JSONL (usnjrnl.py --ocsf output)."""
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_file: Path) -> ParserResult:
        """Execute usnjrnl parser and process the file."""
        try:
            # Create a temporary file for JSON output
            with tempfile.NamedTemporaryFile(
                suffix=".jsonl", mode="wb", delete=False
            ) as usn_output:
                current_dir = Path(__file__).parent.absolute()
                usnjrnl_path = current_dir / "usnjrnl.py"

                os.chmod(usnjrnl_path, 0o755)

                cmd = [
                    sys.executable,
                    str(usnjrnl_path),
                    "--ocsf",
                    "-f",
                    str(input_file),
                    "-o",
                    usn_output.name,
                ]

                try:
                    run_command(cmd)

                    # Extract case and system names (honors worker context override)
                    case_name, system_name = extract_case_system_from_paths(input_file, output_file)

                    # Stream the JSONL file one line at a time.
                    with open(usn_output.name, "r", encoding="utf-8") as f:
                        success, stats = self.process_to_elasticsearch(
                            f, case_name, system_name, from_string=True
                        )

                    return ParserResult(success=success, output_file=None, parsed_data=stats)

                except subprocess.CalledProcessError as e:
                    error_msg = f"USN parser failed: {e.stderr}"
                    logger.error(error_msg)
                    raise Exception(error_msg) from e

                finally:
                    try:
                        os.unlink(usn_output.name)
                    except Exception as e:
                        logger.error(f"Error cleaning up temp file: {e}")

        except Exception as e:
            logger.error(f"Error in parse: {e}", exc_info=True)
            raise Exception(f"USN parser failed: {str(e)}") from e

    def process_to_elasticsearch(
        self, data: str, case_name: str, system_name: str, from_string: bool = False
    ) -> tuple[bool, Dict]:
        """Process USN Journal OCSF data and upload to Elasticsearch."""
        total_start_time = perf_counter()
        total_records = 0
        try:
            mapping = self.get_index_mapping()
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)
            from .path_enrichment import ensure_usnjrnl_path_mapping

            ensure_usnjrnl_path_mapping(self.es)
            total_records, failed = index_action_stream(
                self.es, self.iter_actions(data, case_name, system_name)
            )
            if failed:
                logger.error(f"Failed documents: {failed}")
            self.create_aliases(case_name, system_name)
            total_time = perf_counter() - total_start_time
            stats = {
                "total_records": total_records,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records / total_time:,.2f}"
                if total_time > 0
                else "0",
            }
            return True, stats
        except Exception as e:
            error_msg = f"Error processing to Elasticsearch: {e}"
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def create_aliases(self, case_name: str, system_name: str) -> None:
        """Create Elasticsearch aliases for case and system."""
        aliases = [
            {
                "add": {
                    "index": self.INDEX_NAME,
                    "alias": f"case_{case_name}",
                    "filter": {"term": {"case_name": case_name}},
                }
            },
            {
                "add": {
                    "index": self.INDEX_NAME,
                    "alias": f"system_{system_name}",
                    "filter": {"term": {"system_name": system_name}},
                }
            },
        ]
        self.es.indices.update_aliases(body={"actions": aliases})
        logger.info(f"Created aliases for case '{case_name}' and system '{system_name}'")


def main():
    import argparse

    parser = argparse.ArgumentParser(description="USN Journal Parser")
    parser.add_argument("input_file", help="Path to USN journal file")
    parser.add_argument("output_file", help="Path for output file")

    args = parser.parse_args()

    usn_parser = USNParser()
    result = usn_parser.parse(Path(args.input_file), Path(args.output_file))
    print(result)


if __name__ == "__main__":
    main()
