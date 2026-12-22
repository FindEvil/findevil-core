import re
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Any
from ...base_parser import BaseParser, ParserResult
from ...path_context import extract_case_system_from_paths
import tempfile
import logging

from elasticsearch import helpers

from ...search_blob import build_search_blob

logger = logging.getLogger(__name__)

# OCSF 1.7.0 Process Activity (1007) - Launch (activity_id 1)
OCSF_CLASS_UID_PROCESS_ACTIVITY = 1007
OCSF_ACTIVITY_ID_LAUNCH = 1
OCSF_CATEGORY_UID_SYSTEM_ACTIVITY = 1
OCSF_SEVERITY_ID_INFORMATIONAL = 1
OCSF_TYPE_UID_LAUNCH = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH

UNKNOWN_TIME_MS = 0
UNKNOWN_TIMESTAMP_ISO = "1970-01-01T00:00:00.000Z"


def _normalize_path_for_match(path: str) -> str:
    return path.replace("\\", "/").lower().strip("/")


def _path_suffix_for_mft_lookup(relative_path: str) -> str:
    """Return normalized suffix after case/system segments for MFT wildcard matching."""
    normalized = _normalize_path_for_match(relative_path)
    parts = normalized.split("/")
    # relative_path is case_name/system_name/Users/...
    if len(parts) > 2:
        return "/".join(parts[2:])
    return normalized


def lookup_mft_last_modified_ms(
    es,
    case_name: str,
    system_name: str,
    source_file: str,
) -> Optional[int]:
    """
    Look up StandardInfoLastModified from the MFT index for a ConsoleHost_history.txt path.
    Returns Unix milliseconds or None when MFT data is unavailable.
    """
    path_suffix = _path_suffix_for_mft_lookup(source_file)
    if not path_suffix:
        return None

    wildcard = f"*{path_suffix}"

    query = {
        "size": 1,
        "sort": [{"time": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"type": "mft"}},
                    {"term": {"activity_id": 3}},
                    {
                        "bool": {
                            "should": [
                                {"term": {"unmapped.event_types": "StandardInfoLastModified"}},
                                {
                                    "term": {
                                        "unmapped.event_types.keyword": "StandardInfoLastModified"
                                    }
                                },
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ],
                "should": [
                    {
                        "wildcard": {
                            "file.path.keyword": {"value": wildcard, "case_insensitive": True}
                        }
                    },
                    {"wildcard": {"FullPath": {"value": wildcard, "case_insensitive": True}}},
                ],
                "minimum_should_match": 1,
            }
        },
        "_source": ["time", "file.modified_time"],
    }

    try:
        resp = es.search(index="mft", body=query, timeout="30s")
    except Exception as exc:
        logger.warning("MFT lookup for console history failed: %s", exc)
        return None

    hits = resp.get("hits", {}).get("hits") or []
    if not hits:
        # Broader fallback: any MFT update event for this path, prefer file.modified_time
        fallback_query = {
            "size": 1,
            "sort": [{"time": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"case_name": case_name}},
                        {"term": {"system_name": system_name}},
                        {"term": {"type": "mft"}},
                    ],
                    "should": [
                        {
                            "wildcard": {
                                "file.path.keyword": {"value": wildcard, "case_insensitive": True}
                            }
                        },
                        {"wildcard": {"FullPath": {"value": wildcard, "case_insensitive": True}}},
                    ],
                    "minimum_should_match": 1,
                }
            },
            "_source": ["time", "file.modified_time"],
        }
        try:
            resp = es.search(index="mft", body=fallback_query, timeout="30s")
            hits = resp.get("hits", {}).get("hits") or []
        except Exception as exc:
            logger.warning("MFT fallback lookup for console history failed: %s", exc)
            return None

    if not hits:
        return None

    source = hits[0].get("_source") or {}
    file_obj = source.get("file") or {}
    modified = file_obj.get("modified_time")
    if modified is not None:
        try:
            return int(modified)
        except (TypeError, ValueError):
            pass

    time_val = source.get("time")
    if time_val is not None:
        try:
            return int(time_val)
        except (TypeError, ValueError):
            pass
    return None


def _resolve_last_command_time_ms(
    es,
    case_name: str,
    system_name: str,
    source_file: str,
    input_file: Path,
) -> int:
    """Resolve timestamp for the last command: MFT StandardInfoLastModified, then stat mtime."""
    mft_ms = lookup_mft_last_modified_ms(es, case_name, system_name, source_file)
    if mft_ms and mft_ms > 0:
        return mft_ms
    try:
        mtime_sec = input_file.stat().st_mtime
        return int(mtime_sec * 1000)
    except OSError:
        return UNKNOWN_TIME_MS


def _apply_timestamp_to_doc(doc: Dict[str, Any]) -> None:
    """Set @timestamp and execution_time_unknown on a console history document."""
    unmapped = doc.setdefault("unmapped", {})
    time_ms = doc.get("time", UNKNOWN_TIME_MS)
    try:
        time_ms = int(time_ms)
    except (TypeError, ValueError):
        time_ms = UNKNOWN_TIME_MS

    if time_ms > 0:
        dt = datetime.fromtimestamp(time_ms / 1000.0, tz=timezone.utc)
        doc["@timestamp"] = dt.isoformat()
        unmapped.pop("execution_time_unknown", None)
    else:
        doc["time"] = UNKNOWN_TIME_MS
        doc["@timestamp"] = UNKNOWN_TIMESTAMP_ISO
        unmapped["execution_time_unknown"] = True


def record_to_ocsf(
    command_line: str,
    time_ms: int,
    username: Optional[str],
    source_file: str,
    file_name: str,
    file_extension: str,
    command_index: int,
    is_last_command: bool,
) -> Dict[str, Any]:
    """Build one OCSF 1.7.0 Process Activity (Launch) event for a single command."""
    unmapped: Dict[str, Any] = {
        "source_file": source_file,
        "file_path": source_file,
        "file_name": file_name,
        "file_extension": file_extension,
        "artifact_type": "console_history",
        "command_index": command_index,
        "is_last_command": is_last_command,
    }
    if time_ms <= 0 and not is_last_command:
        unmapped["execution_time_unknown"] = True

    ocsf = {
        "class_uid": OCSF_CLASS_UID_PROCESS_ACTIVITY,
        "type_uid": OCSF_TYPE_UID_LAUNCH,
        "activity_id": OCSF_ACTIVITY_ID_LAUNCH,
        "category_uid": OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        "severity_id": OCSF_SEVERITY_ID_INFORMATIONAL,
        "time": time_ms,
        "process": {
            "name": "powershell.exe",
            "cmd_line": command_line,
            "command_line": command_line,
        },
        "device": {
            "name": "unknown",
            "type_id": 0,
        },
        "unmapped": unmapped,
        "metadata": {
            "version": "1.7.0",
            "product": {"name": "FindEvil Console History Parser", "version": "1.0"},
            "profiles": ["host"],
        },
    }
    if username:
        ocsf["actor"] = {"user": {"name": username}}
    return ocsf


def enrich_console_history_timestamps(es, case_name: str, system_name: str) -> int:
    """
    Backfill last-command console history docs with MFT StandardInfoLastModified when available.
    Returns count of documents updated.
    """
    query = {
        "size": 500,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": system_name}},
                    {"term": {"type": "console_history"}},
                    {"term": {"unmapped.is_last_command": True}},
                ]
            }
        },
        "_source": {"excludes": ["search_blob"]},
    }

    try:
        resp = es.search(index="powershell", body=query, timeout="30s")
    except Exception as exc:
        logger.warning("Console history enrichment search failed: %s", exc)
        return 0

    hits = resp.get("hits", {}).get("hits") or []
    if not hits:
        return 0

    actions: List[Dict[str, Any]] = []
    mft_ms_by_suffix: Dict[str, Optional[int]] = {}
    for hit in hits:
        doc_id = hit.get("_id")
        source = hit.get("_source") or {}
        unmapped = source.get("unmapped") or {}
        source_file = unmapped.get("source_file") or unmapped.get("file_path")
        if not doc_id or not source_file:
            continue

        suffix = _path_suffix_for_mft_lookup(str(source_file))
        if suffix not in mft_ms_by_suffix:
            mft_ms_by_suffix[suffix] = lookup_mft_last_modified_ms(
                es, case_name, system_name, source_file
            )
        mft_ms = mft_ms_by_suffix[suffix]
        if not mft_ms or mft_ms <= 0:
            continue

        current_time = source.get("time", 0)
        try:
            current_time = int(current_time)
        except (TypeError, ValueError):
            current_time = 0

        if current_time == mft_ms:
            continue

        dt = datetime.fromtimestamp(mft_ms / 1000.0, tz=timezone.utc)
        iso_ts = dt.isoformat()
        merged_source = dict(source)
        merged_source["time"] = mft_ms
        merged_source["@timestamp"] = iso_ts
        merged_source["unmapped"] = {
            **(unmapped if isinstance(unmapped, dict) else {}),
            "execution_time_unknown": False,
        }
        actions.append(
            {
                "_op_type": "update",
                "_index": "powershell",
                "_id": doc_id,
                "doc": {
                    "time": mft_ms,
                    "@timestamp": iso_ts,
                    "unmapped": {
                        "execution_time_unknown": False,
                    },
                    "search_blob": build_search_blob(merged_source),
                },
            }
        )

    if not actions:
        return 0

    try:
        success, _failed = helpers.bulk(es, actions, raise_on_error=False, stats_only=True)
        logger.info(
            "Enriched %s console history last-command timestamp(s) for %s/%s",
            success,
            case_name,
            system_name,
        )
        return int(success)
    except Exception as exc:
        logger.warning("Console history enrichment bulk update failed: %s", exc)
        return 0


class ConsoleHistoryParser(BaseParser):
    """Parser for PowerShell Console History files"""

    INDEX_NAME = "powershell"  # Use the powershell index

    def __init__(self):
        super().__init__()
        # Define patterns for different types of commands
        self.patterns = {
            # Single line pattern - matches lines that don't start with space and don't have backticks
            "SingleLine": re.compile(r"^[^ `\n][^`\n]*$"),
            # Multi-line pattern - matches entire function block
            "MultiLine": re.compile(r"^\s+.*?(?:\n\s+.*?)*$", re.MULTILINE | re.DOTALL),
        }

    def get_index_mapping(self) -> Dict:
        """Return the Elasticsearch index mapping for console history (OCSF structure)."""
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
                            "cmd_line": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
                            "command_line": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword"}},
                            },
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

    def extract_username(self, file_path: str) -> Optional[str]:
        """Extract username from PowerShell history file path."""
        try:
            # Look for pattern /Users/<USERNAME>/AppData/
            parts = file_path.split("/")
            for i, part in enumerate(parts):
                if part == "Users" and i + 1 < len(parts):
                    username = parts[i + 1]
                    if username and username != "AppData":  # Verify we got a valid username
                        return username
            return None
        except Exception:
            return None

    def parse_line(self, line: str, previous_lines: List[str] = None) -> Optional[Dict]:
        """Parse a single line or multi-line command."""
        if not line.strip():
            return None

        # Try multi-line first if we have previous lines
        if previous_lines:
            full_text = "\n".join(previous_lines + [line])
            if self.patterns["MultiLine"].match(full_text):
                # Check if this is a complete block (no backtick at the end)
                if not line.rstrip().endswith("`"):
                    # Clean up the command by removing backticks
                    cleaned_command = "\n".join(
                        line.rstrip(" `") for line in full_text.splitlines()
                    ).rstrip()

                    # Only return if we have a complete block
                    if cleaned_command.count("{") == cleaned_command.count("}"):
                        return {
                            "process": {"command_line": cleaned_command, "name": "powershell.exe"},
                            "event": {
                                "kind": "event",
                                "category": "process",
                                "module": "powershell",
                                "dataset": "console_history",
                            },
                        }
                return None  # Keep collecting lines if block isn't complete

        # Try single line
        if self.patterns["SingleLine"].match(line):
            return {
                "process": {"command_line": line.strip(), "name": "powershell.exe"},
                "event": {
                    "kind": "event",
                    "category": "process",
                    "module": "powershell",
                    "dataset": "console_history",
                },
            }

        return None

    def parse(self, input_file: Path, output_path: Path) -> ParserResult:
        """Parse ConsoleHost_history.txt and output JSON documents"""
        try:
            # Extract case and system names (honors worker context override)
            case_name, system_name = extract_case_system_from_paths(input_file, output_path)
            if "media" in input_file.parts:
                media_index = input_file.parts.index("media")
                relative_path = "/".join(input_file.parts[media_index + 1 :])
            else:
                relative_path = str(input_file)

            # Extract username from path
            username = self.extract_username(relative_path)

            default_time_ms = UNKNOWN_TIME_MS

            # Create a temporary JSONL file for processed events
            with tempfile.NamedTemporaryFile(suffix=".jsonl", mode="w+", delete=False) as temp_file:
                # Read the file content
                with open(input_file, "r", encoding="utf-8") as f:
                    content = f.read()

                total_records = 0
                successful_records = 0
                failed_records = 0
                previous_lines = []
                parsed_documents = []  # OCSF records
                command_index = 0

                # Process each line
                for line in content.splitlines():
                    if not line.strip():
                        continue

                    parsed_data = self.parse_line(line, previous_lines)

                    if parsed_data:
                        successful_records += 1
                        command_index += 1
                        command_line = parsed_data["process"]["command_line"]
                        ocsf_record = record_to_ocsf(
                            command_line=command_line,
                            time_ms=default_time_ms,
                            username=username,
                            source_file=relative_path,
                            file_name=input_file.name,
                            file_extension=input_file.suffix[1:] if input_file.suffix else "",
                            command_index=command_index,
                            is_last_command=False,
                        )
                        parsed_documents.append(ocsf_record)
                        previous_lines = []
                    else:
                        previous_lines.append(line)
                        if len(previous_lines) > 100:
                            previous_lines.pop(0)
                            failed_records += 1

                if parsed_documents:
                    last_doc = parsed_documents[-1]
                    last_doc["unmapped"]["is_last_command"] = True
                    last_doc["unmapped"].pop("execution_time_unknown", None)
                    last_time_ms = _resolve_last_command_time_ms(
                        self.es,
                        case_name,
                        system_name,
                        relative_path,
                        input_file,
                    )
                    last_doc["time"] = last_time_ms

                # Write all OCSF documents to temp file
                for document in parsed_documents:
                    temp_file.write(json.dumps(document, ensure_ascii=False) + "\n")

                temp_file.flush()

                # Only process to Elasticsearch if we have records
                if successful_records > 0:
                    success, stats = self.process_to_elasticsearch(
                        temp_file.name, case_name, system_name, from_string=False
                    )
                else:
                    success = True
                    stats = {}

                total_records = successful_records + failed_records
                stats.update(
                    {
                        "total_records": total_records,
                        "successful_records": successful_records,
                        "failed_records": failed_records,
                    }
                )

                return ParserResult(success=success, parsed_data=stats)

        except Exception as e:
            logger.error(f"Error parsing console history: {e}", exc_info=True)
            return ParserResult(success=False, error=str(e))

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> List[Dict]:
        """Prepare bulk index actions from OCSF JSONL; add type, case_name, system_name, @timestamp, device.name."""
        actions = []
        try:
            with open(data, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    doc = dict(record)
                    doc["type"] = "console_history"
                    doc["case_name"] = case_name
                    doc["system_name"] = system_name
                    _apply_timestamp_to_doc(doc)
                    if "device" not in doc:
                        doc["device"] = {}
                    if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                        doc["device"]["name"] = system_name or "unknown"
                    actions.append({"_index": self.INDEX_NAME, "_source": doc})
            logger.info(f"Prepared {len(actions)} actions for bulk indexing")
            return actions
        except Exception as e:
            logger.error(f"Error preparing actions: {e}")
            raise


def create_parser():
    """Create and return the parser instance"""
    return ConsoleHistoryParser()
