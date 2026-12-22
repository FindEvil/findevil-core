#!/usr/bin/python

import json
import logging
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from time import perf_counter


from ..base_parser import BaseParser, ParserResult
from ..path_context import extract_case_system_from_paths
from ..stream_index import index_action_stream, iter_process_stdout, iter_text_lines

logger = logging.getLogger(__name__)

class UALParser(BaseParser):
    """Parser for Windows User Access Logging database files"""
    
    INDEX_NAME = "useraccesslogging"
    
    def __init__(self):
        super().__init__()
        self.current_dir = Path(__file__).parent.absolute()

    def _extract_case_system_from_path(self, input_file: Path, output_dir: Path) -> tuple[str, str]:
        """Extract case_name and system_name (honors worker context override)."""
        return extract_case_system_from_paths(input_file, output_dir)

    def get_index_mapping(self) -> dict:
        """Return the Elasticsearch mapping for UAL index (OCSF structure)."""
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
                    "start_time": {"type": "long"},
                    "end_time": {"type": "long"},
                    "actor": {"properties": {"user": {"properties": {"name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}}}}}},
                    "src_endpoint": {"properties": {"ip": {"type": "ip"}, "hostname": {"type": "text", "fields": {"keyword": {"type": "keyword"}}}}},
                    "device": {"properties": {"name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}}}},
                    "count": {"type": "long"},
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                    "cloud": {"type": "object", "enabled": True}
                }
            }
        }

    def iter_actions(self, data, case_name: str, system_name: str):
        """Yield bulk actions one record at a time."""
        announced = False
        for line in iter_text_lines(data):
            
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                logger.warning(f"Invalid JSON line, skipping: {line[:80]}...")
                continue
            
            # OCSF input: has class_uid, type_uid (from ual.py --ocsf)
            is_ocsf = 'class_uid' in record and 'type_uid' in record
            if not announced:
                announced = True
                if is_ocsf:
                    logger.info("UAL: Processing OCSF-formatted records from ual.py --ocsf")
                else:
                    logger.warning("UAL: Received legacy (non-OCSF) format - check ual.py is invoked with --ocsf")

            if is_ocsf:
                # Add case metadata and @timestamp for ES
                doc = dict(record)
                doc['type'] = 'ual'
                doc['case_name'] = case_name
                doc['system_name'] = system_name
                if 'time' in doc and doc['time']:
                    try:
                        ts_ms = int(doc['time'])
                        dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                        doc['@timestamp'] = dt.isoformat()
                    except (ValueError, TypeError, OSError):
                        doc['@timestamp'] = datetime.now(timezone.utc).isoformat()
                else:
                    doc['@timestamp'] = datetime.now(timezone.utc).isoformat()
                # Set device.name from system_name if not set
                if 'device' not in doc:
                    doc['device'] = {}
                if not doc['device'].get('name') or doc['device'].get('name') == 'unknown':
                    doc['device']['name'] = system_name or 'unknown'
                yield {"_index": self.INDEX_NAME, "_source": doc}
                continue
            
            # Legacy flat JSONL (system_info or access)
            is_system_info = 'system_info' in record
            
            if is_system_info:
                # Handle system information record
                try:
                    dt = datetime.fromisoformat(record['timestamp'].replace(' ', 'T'))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    
                    system_record = {
                        'type': 'ual',
                        'case_name': case_name,
                        'system_name': system_name,
                        'source_type': 'systeminformation',
                        'event_type': 'system_info',
                        '@timestamp': dt.isoformat(),
                        'build_number': record['system_info'].get('build_number'),
                        'platform_id': record['system_info'].get('platform_id'),
                        'suite_mask': record['system_info'].get('suite_mask'),
                        'timezone_raw': record['system_info'].get('timezone_raw'),
                        'timezone': record['system_info'].get('timezone'),
                        'manufacturer': record.get('manufacturer', ''),
                        'model': record.get('model', ''),
                        'source_file': 'SystemInformation.mdb'
                    }
                    
                    yield {
                        "_index": self.INDEX_NAME,
                        "_source": system_record
                    }
                except (ValueError, AttributeError) as e:
                    logger.warning(f"Invalid system information record format: {e}")
                    continue
            else:
                # Clean up fields
                if 'authenticated_user' in record:
                    record['authenticated_user'] = record['authenticated_user'].replace('\u0000', '')
                
                # Convert numeric fields
                if 'count' in record:
                    try:
                        record['count'] = int(record['count'])
                    except (ValueError, TypeError):
                        record['count'] = 0

                if 'total_accesses' in record:
                    try:
                        record['total_accesses'] = int(record['total_accesses'])
                    except (ValueError, TypeError):
                        record['total_accesses'] = 0

                # Handle special IP address cases
                mac_address = None
                dns_hostname = None
                if 'ip_address' in record:
                    if record['ip_address'] == 'Local Host ::1':
                        record['ip_address'] = '::1'
                    elif record['ip_address']:
                        # Check if the IP address contains MAC address info
                        if ' IPv6 MAC: ' in record['ip_address']:
                            ip_parts = record['ip_address'].split(' IPv6 MAC: ')
                            record['ip_address'] = ip_parts[0].strip()
                            mac_address = ip_parts[1] if len(ip_parts) > 1 else None
                        else:
                            # Extract DNS correlation if it exists
                            if ' (' in record['ip_address']:
                                ip_parts = record['ip_address'].split(' (')
                                record['ip_address'] = ip_parts[0].strip()
                                dns_hostname = ip_parts[1].rstrip(')') if len(ip_parts) > 1 else None
                            else:
                                # Just clean up any whitespace
                                record['ip_address'] = record['ip_address'].strip()
                    else:
                        record['ip_address'] = None

                # Create base record without timestamps
                base_record = {
                    'type': 'ual',
                    'case_name': case_name,
                    'system_name': system_name,
                    'source_type': 'access',
                    'role_guid': record.get('role_guid'),
                    'role_description': record.get('role_description'),
                    'authenticated_user': record.get('authenticated_user'),
                    'total_accesses': record.get('total_accesses'),
                    'ip_address': record.get('ip_address'),
                    'dns_hostname': dns_hostname,
                    'mac_address': mac_address,
                    'tenant_id': record.get('tenant_id'),
                    'source_file': record.get('source_file'),
                    'count': record.get('count')
                }

                # Create records for each timestamp type
                if 'insert_date' in record and record['insert_date']:
                    try:
                        dt = datetime.fromisoformat(record['insert_date'].replace(' ', 'T'))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        
                        insert_record = base_record.copy()
                        insert_record['@timestamp'] = dt.isoformat()
                        insert_record['event_type'] = 'insert_date'
                        insert_record['insert_date'] = dt.isoformat()
                        
                        # Add last_access if available
                        if 'last_access' in record and record['last_access']:
                            try:
                                last_dt = datetime.fromisoformat(record['last_access'].replace(' ', 'T'))
                                if last_dt.tzinfo is None:
                                    last_dt = last_dt.replace(tzinfo=timezone.utc)
                                insert_record['last_access'] = last_dt.isoformat()
                            except (ValueError, AttributeError):
                                pass
                        
                        yield {
                            "_index": self.INDEX_NAME,
                            "_source": insert_record
                        }
                    except (ValueError, AttributeError):
                        logger.warning(f"Invalid insert_date format: {record.get('insert_date')}")

                if 'last_access' in record and record['last_access']:
                    try:
                        dt = datetime.fromisoformat(record['last_access'].replace(' ', 'T'))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        
                        access_record = base_record.copy()
                        access_record['@timestamp'] = dt.isoformat()
                        access_record['event_type'] = 'last_access'
                        access_record['last_access'] = dt.isoformat()
                        
                        # Add insert_date if available
                        if 'insert_date' in record and record['insert_date']:
                            try:
                                insert_dt = datetime.fromisoformat(record['insert_date'].replace(' ', 'T'))
                                if insert_dt.tzinfo is None:
                                    insert_dt = insert_dt.replace(tzinfo=timezone.utc)
                                access_record['insert_date'] = insert_dt.isoformat()
                            except (ValueError, AttributeError):
                                pass
                        
                        yield {
                            "_index": self.INDEX_NAME,
                            "_source": access_record
                        }
                    except (ValueError, AttributeError):
                        logger.warning(f"Invalid last_access format: {record.get('last_access')}")

    def prepare_actions(self, data: str, case_name: str, system_name: str) -> list[dict]:
        """Prepare the actions for bulk indexing. Handles OCSF input from ual.py --ocsf."""
        return list(self.iter_actions(data, case_name, system_name))

    def parse(self, input_file: Path, output_dir: Path) -> ParserResult:
        """Execute UAL parser and process the file."""
        try:
            # Create temporary file for intermediate output
            with tempfile.NamedTemporaryFile(suffix='.jsonl', mode='w', delete=False) as temp_output:
                temp_output_path = temp_output.name
                cmd = [
                    sys.executable,
                    str(self.current_dir / 'ual.py'),
                    '--ocsf',
                    '-o',
                    str(input_file)
                ]
                logger.info(f"UAL: Running ual.py with --ocsf: {' '.join(cmd)}")

                try:
                    case_name, system_name = self._extract_case_system_from_path(input_file, output_dir)
                    success, stats = self.process_to_elasticsearch(
                        iter_process_stdout(cmd),
                        case_name,
                        system_name,
                        from_string=True
                    )
                        
                    return ParserResult(
                        success=success,
                        output_file=None,
                        parsed_data=stats
                    )
                    
                except subprocess.CalledProcessError as e:
                    error_msg = f"UAL parser failed: {e.stderr}"
                    logger.error(error_msg)
                    raise Exception(error_msg) from e
                    
                finally:
                    try:
                        os.unlink(temp_output_path)
                    except Exception as e:
                        logger.error(f"Error cleaning up temp file: {e}")
            
        except Exception as e:
            logger.error(f"Error in parse: {e}", exc_info=True)
            raise Exception(f"UAL parser failed: {str(e)}") from e

    def process_to_elasticsearch(self, data: str, case_name: str, system_name: str, from_string: bool = False) -> tuple[bool, dict]:
        """Process UAL data and upload to Elasticsearch."""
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
                self.es, self.iter_actions(data, case_name, system_name)
            )
            logger.info(
                "Uploaded %s UAL records (%s failed)",
                total_records,
                failed_records,
            )
            
            # Create aliases
            logger.info(f"Creating aliases for case '{case_name}' and system '{system_name}'")
            self.create_aliases(case_name, system_name, self.INDEX_NAME)
            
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

def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Parse Windows User Access Logging files to Elasticsearch'
    )
    parser.add_argument('input_file', help='Path to UAL database file')
    parser.add_argument('output_file', help='Path for output JSONL file')
    
    args = parser.parse_args()
    
    ual_parser = UALParser()
    result = ual_parser.parse(
        Path(args.input_file),
        Path(args.output_file)
    )
    print(result)

if __name__ == '__main__':
    main()
