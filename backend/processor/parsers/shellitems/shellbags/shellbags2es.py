#!/usr/bin/python

import os
import sys
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path
import subprocess
import tempfile
import logging
from ...base_parser import BaseParser, ParserResult
from ...path_context import extract_case_system_from_paths
from ...stream_index import index_action_stream, iter_process_stdout, iter_text_lines
from time import perf_counter

logger = logging.getLogger(__name__)

class ShellBagsParser(BaseParser):
    """Parser for Windows ShellBags registry entries"""
    
    INDEX_NAME = "shellbags"
    
    def __init__(self):
        super().__init__()
        self.current_dir = Path(__file__).parent.absolute()

    def get_index_mapping(self) -> dict:
        """Return the Elasticsearch mapping for ShellBags index."""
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
                            "type_id": {"type": "integer"}
                        }
                    },
                    "file": {
                        "properties": {
                            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "path": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "type_id": {"type": "integer"},
                            "created_time": {"type": "date"},
                            "modified_time": {"type": "date"},
                            "accessed_time": {"type": "date"},
                            "ext": {"type": "keyword"}
                        }
                    },
                    "actor": {
                        "properties": {
                            "user": {
                                "properties": {
                                    "name": {"type": "keyword"}
                                }
                            }
                        }
                    },
                    "is_deleted": {"type": "boolean"},
                    "recovered_from_logs": {"type": "boolean"},
                    "unmapped": {
                        "properties": {
                            "shell_type": {"type": "keyword"},
                            "navigation_path": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "mft_entry": {"type": "long"},
                            "mft_sequence": {"type": "long"},
                            "mft_reference": {"type": "keyword"},
                            "mru_position": {"type": "integer"},
                            "child_bags_count": {"type": "integer"},
                            "has_extension_blocks": {"type": "boolean"},
                            "has_been_explored": {"type": "boolean"},
                            "extension_block_count": {"type": "integer"},
                            "miscellaneous": {"type": "keyword"},
                            "registry_key": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "registry_value": {"type": "keyword"},
                            "registry_data": {"type": "keyword"},
                            "registry_modified_time": {"type": "date"},
                            "is_deleted": {"type": "boolean"},
                            "recovered_from_logs": {"type": "boolean"}
                        }
                    }
                }
            }
        }

    @staticmethod
    def _username_from_path(path: str | None) -> str | None:
        """Best-effort \\Users\\<name>\\ extraction (hive path or file path)."""
        if not path:
            return None
        normalized = str(path).replace("/", "\\")
        lower = normalized.lower()
        marker = "\\users\\"
        idx = lower.find(marker)
        if idx == -1:
            return None
        username = normalized[idx + len(marker) :].split("\\")[0].strip()
        if not username or username.lower() in {
            "unknown",
            "public",
            "default",
            "default user",
            "all users",
        }:
            return None
        return username

    def iter_actions(
        self,
        data,
        case_name: str,
        system_name: str,
        hive_username: str | None = None,
    ):
        """Yield one bulk action per JSONL line."""
        for line in iter_text_lines(data):
            
            try:
                record = json.loads(line)

                # Prefer parser actor; fall back to hive path username for GUID bags.
                actor_user = (record.get("actor") or {}).get("user") or {}
                actor_name = str(actor_user.get("name") or "").strip()
                if (not actor_name or actor_name.lower() == "unknown") and hive_username:
                    record["actor"] = {"user": {"name": hive_username}}
                elif actor_name.lower() == "unknown":
                    record.pop("actor", None)
                
                # Use the 'time' field as @timestamp since it's in OCSF format
                timestamp = record.get('time', 0)
                if timestamp > 0:
                    # Convert from milliseconds to ISO format
                    dt = datetime.fromtimestamp(timestamp / 1000, tz=timezone.utc)
                    record['@timestamp'] = dt.isoformat()
                else:
                    record['@timestamp'] = datetime.now(timezone.utc).isoformat()
                
                # Add metadata
                record['type'] = 'shellbags'
                record['case_name'] = case_name
                record['system_name'] = system_name
                
                # Ensure all date fields are timezone-aware
                for date_field in ['created_time', 'modified_time', 'accessed_time', 'registry_modified_time']:
                    if date_field in record.get('file', {}):
                        if isinstance(record['file'][date_field], (int, float)) and record['file'][date_field] > 0:
                            dt = datetime.fromtimestamp(record['file'][date_field] / 1000, tz=timezone.utc)
                            record['file'][date_field] = dt.isoformat()
                        else:
                            record['file'][date_field] = None
                    elif date_field in record.get('unmapped', {}):
                        if isinstance(record['unmapped'][date_field], (int, float)) and record['unmapped'][date_field] > 0:
                            dt = datetime.fromtimestamp(record['unmapped'][date_field] / 1000, tz=timezone.utc)
                            record['unmapped'][date_field] = dt.isoformat()
                        else:
                            record['unmapped'][date_field] = None
                
                yield {
                    "_index": self.INDEX_NAME,
                    "_source": record
                }

            except json.JSONDecodeError as e:
                logger.error(f"Error parsing JSON line: {e}")
                continue
            except Exception as e:
                logger.error(f"Error processing record: {e}")
                continue

    def prepare_actions(
        self,
        data: str,
        case_name: str,
        system_name: str,
        hive_username: str | None = None,
    ) -> list[dict]:
        """Prepare the actions for bulk indexing."""
        return list(self.iter_actions(data, case_name, system_name, hive_username=hive_username))

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        """Execute shellbags parser and process the file."""
        try:
            # Create temporary file for intermediate output
            with tempfile.NamedTemporaryFile(suffix='.jsonl', mode='wb', delete=False) as temp_output:
                cmd = [
                    sys.executable,
                    str(self.current_dir / 'shellbags.py'),
                    str(input_file),
                    '-o', 'jsonl'
                ]
                # Backend root (/app in Docker) so shellbags.py can import
                # processor.parsers.registry.hive_reader without a sys.path hack.
                backend_root = None
                for parent in self.current_dir.resolve().parents:
                    if (parent / "processor" / "parsers").is_dir():
                        backend_root = parent
                        break
                child_env = os.environ.copy()
                if backend_root is not None:
                    existing = child_env.get("PYTHONPATH", "").strip()
                    root = str(backend_root)
                    child_env["PYTHONPATH"] = (
                        root if not existing else f"{root}{os.pathsep}{existing}"
                    )

                try:
                    case_name, system_name = extract_case_system_from_paths(
                        input_file, output_dir
                    )
                    success, stats = self.process_to_elasticsearch(
                        iter_process_stdout(cmd, env=child_env),
                        case_name,
                        system_name,
                        from_string=True,
                        hive_username=self._username_from_path(str(input_file)),
                    )
                        
                    return ParserResult(
                        success=success,
                        output_file=None,
                        parsed_data=stats
                    )
                    
                except subprocess.CalledProcessError as e:
                    stderr = (e.stderr or "").strip()
                    stdout = (e.stdout or "").strip()
                    detail = stderr or stdout or f"exit code {e.returncode}"
                    error_msg = f"ShellBags parser failed: {detail}"
                    logger.error("%s (cmd=%s)", error_msg, cmd)
                    raise Exception(error_msg) from e
                    
                finally:
                    try:
                        os.unlink(temp_output.name)
                    except Exception as e:
                        logger.error(f"Error cleaning up temp file: {e}")
            
        except Exception as e:
            logger.error(f"Error in parse: {e}", exc_info=True)
            raise Exception(f"ShellBags parser failed: {str(e)}") from e

    def process_to_elasticsearch(
        self,
        data: str,
        case_name: str,
        system_name: str,
        from_string: bool = False,
        hive_username: str | None = None,
    ) -> tuple[bool, dict]:
        """Process ShellBags data and upload to Elasticsearch."""
        total_start_time = perf_counter()
        total_records = 0
        failed_records = 0

        try:
            # Create/update index with mapping
            mapping = self.get_index_mapping()
            logger.info(f"Creating/updating index '{self.INDEX_NAME}' with mapping")
            self.create_index_if_not_exists(self.INDEX_NAME, mapping)
            
            # Prepare and bulk index the records
            total_records, failed_records = index_action_stream(
                self.es,
                self.iter_actions(
                    data, case_name, system_name, hive_username=hive_username
                ),
            )
            logger.info(
                "Uploaded %s shellbag records (%s failed)",
                total_records,
                failed_records,
            )
            
            # Create aliases
            logger.info(f"Creating aliases for case '{case_name}' and system '{system_name}'")
            self.create_aliases(case_name, system_name)
            
            total_time = perf_counter() - total_start_time
            
            stats = {
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records/total_time:,.2f}" if total_time > 0 else "0"
            }
            logger.info(f"Elasticsearch processing completed: {stats}")
            
            return True, stats
            
        except Exception as e:
            error_msg = f"Error processing to Elasticsearch: {e}"
            logger.error(error_msg, exc_info=True)
            return False, {"error": error_msg}

    def create_index_if_not_exists(self, index_name: str, mapping: dict) -> None:
        """Create Elasticsearch index if it doesn't exist."""
        from ...es_index_settings import apply_default_index_settings
        from ...search_blob import merge_search_blob_mapping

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
                    "filter": {"term": {"case_name": case_name}}
                }
            },
            {
                "add": {
                    "index": self.INDEX_NAME,
                    "alias": f"system_{system_name}",
                    "filter": {"term": {"system_name": system_name}}
                }
            }
        ]
        self.es.indices.update_aliases(body={"actions": aliases})
        logger.info(f"Created aliases for case '{case_name}' and system '{system_name}'")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Parse Windows ShellBags registry files to JSONL format'
    )
    parser.add_argument('input_file', help='Path to registry file (UsrClass.dat or NTUSER.DAT)')
    parser.add_argument('output_file', help='Path for output JSONL file')
    
    args = parser.parse_args()
    
    shellbags_parser = ShellBagsParser()
    result = shellbags_parser.parse(
        Path(args.input_file),
        Path(args.output_file)
    )
    print(result)

if __name__ == '__main__':
    main()
