#!/usr/bin/python

import json
import logging
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter

from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..stream_index import index_action_stream, iter_text_lines

logger = logging.getLogger(__name__)


def collect_prefetch_stdout(cmd: list[str]) -> str:
    """Run prefetch.py and buffer valid JSONL from stdout after a clean exit.

    Stderr is drained to a temp file so stdout/stderr cannot deadlock. Non-JSON
    stdout lines are skipped and logged (never indexed). On non-zero exit, raises
    CalledProcessError and indexes nothing — the small .pf output is held in
    memory until the child succeeds.
    """
    err_path = None
    proc = None
    json_lines: list[str] = []
    non_json_lines: list[str] = []
    try:
        with tempfile.NamedTemporaryFile(
            suffix=".prefetch.err", mode="w", delete=False, encoding="utf-8"
        ) as err_file:
            err_path = err_file.name
        with open(err_path, "w", encoding="utf-8") as err_handle:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=err_handle,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.stdout is None:
                raise RuntimeError("prefetch stdout pipe missing")
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                except json.JSONDecodeError:
                    logger.warning(
                        "Skipping non-JSON prefetch stdout line: %s",
                        line[:200],
                    )
                    non_json_lines.append(line)
                    continue
                json_lines.append(line)
            proc.wait()
        stderr = ""
        try:
            stderr = Path(err_path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            stderr = ""
        if proc.returncode not in (0, None):
            stdout_detail = "\n".join(non_json_lines)
            detail = (stderr or stdout_detail).strip() or f"exit code {proc.returncode}"
            raise subprocess.CalledProcessError(
                proc.returncode,
                cmd,
                output=stdout_detail,
                stderr=detail,
            )
        return "\n".join(json_lines) + ("\n" if json_lines else "")
    finally:
        if proc is not None and proc.stdout is not None:
            proc.stdout.close()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        if err_path:
            try:
                os.unlink(err_path)
            except OSError as exc:
                logger.error("Error cleaning up prefetch stderr temp file: %s", exc)


class PrefetchParser(BaseParser):
    """Parser for Windows Prefetch files (OCSF 1.7.0 Process Activity - Launch)."""

    INDEX_NAME = "prefetch"

    def __init__(self):
        super().__init__()
        self.current_dir = Path(__file__).parent.absolute()

    def get_index_mapping(self) -> dict:
        """Return the Elasticsearch mapping for Prefetch index (OCSF structure)."""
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
                            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                        }
                    },
                    "device": {
                        "properties": {
                            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "type_id": {"type": "integer"},
                        }
                    },
                    "actor": {"type": "object", "enabled": True},
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                }
            }
        }

    def iter_actions(self, data, case_name: str, system_name: str):
        """Yield one bulk action per JSONL line."""
        for line in iter_text_lines(data):
            record = json.loads(line)
            doc = dict(record)
            doc["type"] = "prefetch"
            doc["case_name"] = case_name
            doc["system_name"] = system_name
            if "time" in doc and doc["time"]:
                try:
                    ts_ms = int(doc["time"])
                    dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                    doc["@timestamp"] = dt.isoformat()
                except (ValueError, TypeError, OSError):
                    continue
            else:
                continue
            if "device" not in doc:
                doc["device"] = {}
            if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                doc["device"]["name"] = system_name or "unknown"
            unmapped = doc.get("unmapped") or {}
            process_name = (doc.get("process") or {}).get("name") or ""
            prefetch_hash = unmapped.get("prefetch_hash") or ""
            doc_id = f"{case_name}|{system_name}|{process_name}|{prefetch_hash}|{doc.get('time')}"
            yield {"_index": self.INDEX_NAME, "_id": doc_id, "_source": doc}

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        """Prepare bulk index actions from OCSF JSONL (prefetch.py --ocsf output)."""
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        """Execute prefetch parser and process the file.

        Child stdout is read line by line (no JSONL temp file). Valid JSON lines
        are buffered until the child exits cleanly, then indexed. Indexing is
        all-or-nothing: a non-zero exit indexes nothing.
        """
        cmd = [
            sys.executable,
            str(self.current_dir / "prefetch.py"),
            "--volumes",
            "--ocsf",
            "-f",
            str(input_file),
        ]
        try:
            try:
                buffered = collect_prefetch_stdout(cmd)
                case_name, system_name = extract_case_system_from_paths(input_file, output_dir)
                success, stats = self.process_to_elasticsearch(
                    buffered,
                    case_name,
                    system_name,
                    from_string=True,
                )
                return ParserResult(
                    success=success,
                    output_file=None,
                    parsed_data=stats,
                )
            except subprocess.CalledProcessError as e:
                # prefetch.py may print errors to stdout or stderr; prefer stderr.
                stderr = (e.stderr or "").strip()
                stdout = (e.stdout or "").strip()
                detail = stderr or stdout or f"exit code {e.returncode}"
                error_msg = f"Prefetch parser failed: {detail}"
                logger.error("%s (cmd=%s)", error_msg, cmd)
                raise Exception(error_msg) from e
        except Exception as e:
            logger.error(f"Error in parse: {e}", exc_info=True)
            message = str(e)
            if message.startswith("Prefetch parser failed:"):
                raise
            raise Exception(f"Prefetch parser failed: {message}") from e

    def process_to_elasticsearch(
        self, data: str, case_name: str, system_name: str, from_string: bool = False
    ) -> tuple[bool, dict]:
        """Process Prefetch data and upload to Elasticsearch."""
        total_start_time = perf_counter()
        total_records = 0
        failed_records = 0

        try:
            # Create/update index with mapping
            mapping = self.get_index_mapping()
            logger.info(f"Creating/updating index '{self.INDEX_NAME}' with mapping")
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)

            total_records, failed_records = index_action_stream(
                self.es, self.iter_actions(data, case_name, system_name)
            )
            logger.info(
                "Uploaded %s prefetch records (%s failed) to '%s'",
                total_records,
                failed_records,
                self.INDEX_NAME,
            )

            # Create aliases
            logger.info(f"Creating aliases for case '{case_name}' and system '{system_name}'")
            self.create_aliases(case_name, system_name)

            total_time = perf_counter() - total_start_time

            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records / total_time:,.2f}"
                if total_time > 0
                else "0",
            }
            logger.info(f"Elasticsearch processing completed: {stats}")

            return True, stats

        except Exception as e:
            error_msg = f"Error processing to Elasticsearch: {e}"
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def create_index_if_not_exists(self, index_name: str, mapping: dict) -> None:
        """Create Elasticsearch index if it doesn't exist."""
        from ..es_index_settings import apply_default_index_settings
        from ..search_blob import merge_search_blob_mapping

        merge_search_blob_mapping(mapping)
        apply_default_index_settings(index_name, mapping)
        try:
            if not self.es.indices.exists(index=index_name):
                logger.info(f"Creating new index '{index_name}'")
                self.es.indices.create(index=index_name, body=mapping)
                logger.info(f"Successfully created index '{index_name}'")
            else:
                logger.info(f"Index '{index_name}' already exists")
                # Update mapping for existing index
                logger.info(f"Updating mapping for index '{index_name}'")
                self.es.indices.put_mapping(index=index_name, body=mapping["mappings"])
                logger.info(f"Successfully updated mapping for index '{index_name}'")
        except Exception as e:
            logger.error(f"Error creating/updating index '{index_name}': {e}", exc_info=True)
            raise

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

    parser = argparse.ArgumentParser(description="Parse Windows Prefetch files to JSONL format")
    parser.add_argument("input_file", help="Path to prefetch file")
    parser.add_argument("output_file", help="Path for output JSONL file")

    args = parser.parse_args()

    prefetch_parser = PrefetchParser()
    result = prefetch_parser.parse(Path(args.input_file), Path(args.output_file))
    print(result)


if __name__ == "__main__":
    main()
