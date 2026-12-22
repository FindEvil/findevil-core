from ...base_parser import BaseParser, ParserResult
from ...path_context import extract_case_system_from_paths
from pathlib import Path
from typing import Dict, List, Any, Optional
import re
import logging
import json
import hashlib
from time import perf_counter
from datetime import datetime, timedelta, timezone
import os

logger = logging.getLogger(__name__)

# OCSF 1.7.0 constants
OCSF_CLASS_UID_DETECTION_FINDING = 2004
OCSF_CLASS_UID_PROCESS_ACTIVITY = 1007
OCSF_CATEGORY_UID_FINDINGS = 2
OCSF_CATEGORY_UID_SYSTEM_ACTIVITY = 1
OCSF_ACTIVITY_ID_CREATE = 1
OCSF_ACTIVITY_ID_OTHER = 99
OCSF_ACTIVITY_ID_LAUNCH = 1
OCSF_SEVERITY_ID_INFORMATIONAL = 1
OCSF_TYPE_UID_DETECTION_CREATE = OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_CREATE
OCSF_TYPE_UID_DETECTION_OTHER = OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_OTHER
OCSF_TYPE_UID_PROCESS_LAUNCH = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH

# Event types that map to Detection Finding (Create) when they carry a malware signature
MALWARE_DETECTION_EVENTS = {"Detection", "Detection_add"}
# Event types that map to Process Activity (Launch) with rich process details
PROCESS_ACTIVITY_EVENTS = {"CommandLine", "EstimatedImpact", "BMTelemetry"}

# OCSF severity_id: 3=Medium, 4=High; status_id: 1=New
OCSF_SEVERITY_ID_MEDIUM = 3
OCSF_SEVERITY_ID_HIGH = 4
OCSF_STATUS_ID_NEW = 1
# Observable type_ids: 45=File Path, 13=Command Line, 15=Process ID; Resource role_id: 1=Target
OCSF_OBSERVABLE_TYPE_ID_FILE_PATH = 45
OCSF_OBSERVABLE_TYPE_ID_CMD_LINE = 13
OCSF_OBSERVABLE_TYPE_ID_PROCESS_ID = 15
OCSF_RESOURCE_ROLE_ID_TARGET = 1
# OCSF File type_id: 1=Regular File, 8=Executable File
OCSF_FILE_TYPE_ID_REGULAR = 1
OCSF_FILE_TYPE_ID_EXECUTABLE = 8
# OCSF impact_id: 3=High (map from severity_id 4)
OCSF_IMPACT_ID_HIGH = 3
# Executable extensions for file type_id
EXECUTABLE_EXTENSIONS = (".exe", ".bat", ".cmd", ".com", ".ps1", ".vbs", ".js", ".scr")
# Malware classification_ids (OCSF 1.7.0): 2=Backdoor, 10=Ransomware, 18=Trojan, 19=Virus, 22=Worm, 99=Other
DEFENDER_CATEGORY_TO_MALWARE_CLASSIFICATION: Dict[str, int] = {
    "Backdoor": 2,
    "Ransom": 10,
    "Ransomware": 10,
    "Trojan": 18,
    "Virus": 19,
    "Worm": 22,
    "Behavior": 99,
    "Adware": 1,
    "Spyware": 17,
    "Rootkit": 15,
    "Exploit": 8,
}


def _finding_uid(time_ms: int, *parts: Any) -> str:
    """Generate a stable unique id for finding_info.uid."""
    key = ":".join(str(p) for p in (time_ms,) + parts if p not in (None, ""))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _filetime_to_unix_ms(ft: Any) -> Optional[int]:
    """Convert Windows FILETIME (100ns since 1601-01-01) to Unix milliseconds. Returns None if invalid."""
    try:
        ft_int = int(ft)
    except (TypeError, ValueError):
        return None
    EPOCH_AS_FILETIME = 116444736000000000  # January 1, 1970 in FILETIME 100ns units
    if ft_int < EPOCH_AS_FILETIME:
        return None
    return (ft_int - EPOCH_AS_FILETIME) // 10000


def _iso_to_unix_ms(iso_str: Optional[str]) -> Optional[int]:
    """Convert ISO format timestamp to Unix milliseconds. Returns None if parse fails."""
    if not iso_str:
        return None
    try:
        s = iso_str.strip().rstrip("Z")
        if "." in s:
            dt = datetime.fromisoformat(s.replace("Z", ""))
        else:
            dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except (ValueError, TypeError):
        return None


def _file_object_from_path(file_path: str) -> Dict[str, Any]:
    """Build OCSF File object from file path. type_id 1=Regular File, 8=Executable."""
    path_norm = file_path.replace("/", os.sep)
    name = os.path.basename(path_norm) or file_path
    type_id = OCSF_FILE_TYPE_ID_REGULAR
    if name:
        ext = os.path.splitext(name)[1].lower()
        if ext in EXECUTABLE_EXTENSIONS:
            type_id = OCSF_FILE_TYPE_ID_EXECUTABLE
    return {"path": file_path, "name": name, "type_id": type_id}


def _flat_to_ocsf(flat: Dict[str, Any], log_type: str) -> Dict[str, Any]:
    """Build an OCSF envelope from a flat parsed record. Puts all flat fields into unmapped."""
    event_type = flat.get("event_type") or "Unknown"
    ts_iso = flat.get("@timestamp")
    time_ms = _iso_to_unix_ms(ts_iso)
    if time_ms is None:
        time_ms = int(datetime.now(timezone.utc).timestamp() * 1000)

    unmapped = dict(flat)
    unmapped.setdefault("log_type", log_type)
    unmapped.setdefault("artifact_type", "mplog")
    unmapped["event_type"] = event_type

    metadata = {
        "version": "1.7.0",
        "product": {"name": "FindEvil Defender MP Log Parser", "version": "1.0"},
        "profiles": ["host"],
    }
    device = {"name": "unknown", "type_id": 0}

    # Common observables (can be used by both Detection Finding and Process Activity)
    observables_list: List[Dict[str, Any]] = []
    if flat.get("file_path"):
        observables_list.append({"type_id": OCSF_OBSERVABLE_TYPE_ID_FILE_PATH, "value": flat["file_path"]})
    if flat.get("cmdline"):
        observables_list.append({"type_id": OCSF_OBSERVABLE_TYPE_ID_CMD_LINE, "value": flat["cmdline"][:2000]})
    pid_val = None
    if flat.get("process_info"):
        pid_val = flat["process_info"].get("pid") or flat["process_info"].get("process_id")
    elif flat.get("process_id") is not None:
        pid_val = flat["process_id"]
    if pid_val is not None and str(pid_val).strip() != "":
        observables_list.append({"type_id": OCSF_OBSERVABLE_TYPE_ID_PROCESS_ID, "value": str(pid_val)})

    # Decide whether this should be a Detection Finding (2004) or Process Activity (1007)
    has_signature = bool(flat.get("av_signature"))
    is_malware_detection = event_type in MALWARE_DETECTION_EVENTS and has_signature
    is_ems_detection = bool(flat.get("ems_detection"))

    if not (is_malware_detection or is_ems_detection):
        # Process Activity (1007) for all non-malware / operational / telemetry events
        process: Dict[str, Any] = {}
        if event_type == "CommandLine":
            full_cmd = flat.get("full_command") or ""
            process["name"] = flat.get("executable") or "unknown"
            process["cmd_line"] = full_cmd
            process["command_line"] = full_cmd
        elif event_type == "EstimatedImpact":
            process["name"] = flat.get("process_image_name") or "unknown"
            if isinstance(process["name"], str):
                process["name"] = process["name"].strip() or "unknown"
            if process["name"] == "unknown" and flat.get("process_id") is not None:
                # Common PIDs when process_image_name is empty
                pid_str = str(flat["process_id"])
                if pid_str == "4":
                    process["name"] = "System"
                elif pid_str == "0":
                    process["name"] = "Idle"
            if flat.get("process_id") is not None:
                process["pid"] = flat["process_id"]
        elif event_type == "BMTelemetry":
            process["name"] = flat.get("imagepath") or "unknown"
            if flat.get("processid") is not None:
                process["pid"] = flat["processid"]
        else:
            # Generic process context for other telemetry/operational events
            process["name"] = flat.get("process_name") or flat.get("imagepath") or "unknown"
            if flat.get("process_id") is not None:
                process["pid"] = flat["process_id"]

        if not process:
            process["name"] = "unknown"

        # Process Activity observables: reuse common observables, but also add EstimatedImpact max_time_file
        pa_observables: List[Dict[str, Any]] = list(observables_list)
        if event_type == "EstimatedImpact" and flat.get("max_time_file"):
            mf = flat["max_time_file"]
            if isinstance(mf, str) and mf.strip():
                pa_observables.append({"type_id": OCSF_OBSERVABLE_TYPE_ID_FILE_PATH, "value": mf[:2000]})

        result: Dict[str, Any] = {
            "class_uid": OCSF_CLASS_UID_PROCESS_ACTIVITY,
            "type_uid": OCSF_TYPE_UID_PROCESS_LAUNCH,
            "activity_id": OCSF_ACTIVITY_ID_LAUNCH,
            "category_uid": OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
            "severity_id": OCSF_SEVERITY_ID_INFORMATIONAL,
            "time": time_ms,
            "process": process,
            "device": device,
            "unmapped": unmapped,
            "metadata": metadata,
        }
        if pa_observables:
            result["observables"] = pa_observables
        return result

    # Detection Finding (2004): only true malware detections with explicit signatures (DETECTION/DETECTION_ADD or EMS detection)
    activity_id = OCSF_ACTIVITY_ID_CREATE
    type_uid = OCSF_CLASS_UID_DETECTION_FINDING * 100 + activity_id

    # Build finding_info (required): uid, title, desc
    title = ""
    desc = ""
    if event_type in {"Detection", "Detection_add"}:
        title = flat.get("av_signature") or event_type
        desc = flat.get("message") or flat.get("file_path") or flat.get("cmdline") or ""
    elif event_type == "ResourceScan":
        title = "Resource Scan"
        desc = flat.get("threat_name") or flat.get("resource_path") or str(flat.get("start_time", ""))
    elif is_ems_detection:
        title = flat.get("av_signature") or "EMS detection"
        desc = flat.get("message") or ""
    else:
        # Should not reach here for non-malware events because they are handled as Process Activity
        title = flat.get("av_signature") or event_type
        desc = flat.get("message") or flat.get("file_path") or flat.get("cmdline") or str(flat)

    finding_uid = _finding_uid(time_ms, title, desc, flat.get("file_path"), flat.get("cmdline"))
    finding_info: Dict[str, Any] = {
        "uid": finding_uid,
        "title": title,
        "desc": desc,
    }

    # Recommended: message
    if event_type in {"Detection", "Detection_add"}:
        det_type = flat.get("detection_type") or "unknown"
        target = flat.get("file_path") or flat.get("cmdline") or ""
        if flat.get("process_info"):
            target = target or f"process pid:{flat['process_info'].get('pid')}"
        message = f"Microsoft Defender detection: {title} ({det_type}): {target or 'N/A'}"
    elif event_type == "ResourceScan":
        message = f"Resource Scan: {desc or 'N/A'}"
    elif event_type == "MiniFilterBlocked":
        message = f"Mini-filter blocked file: {flat.get('file_path') or 'N/A'}"
    else:
        message = desc or title

    # Recommended: resources (affected target)
    resources: List[Dict[str, Any]] = []
    if event_type in {"Detection", "Detection_add", "ResourceScan", "MiniFilterBlocked"}:
        fp = flat.get("file_path")
        cmd = flat.get("cmdline")
        if fp:
            resources.append({"name": fp, "role_id": OCSF_RESOURCE_ROLE_ID_TARGET, "type": "file"})
        elif cmd:
            name = cmd[:500] + ("..." if len(cmd) > 500 else "")
            resources.append({"name": name, "role_id": OCSF_RESOURCE_ROLE_ID_TARGET, "type": "cmdline"})
        elif event_type == "ResourceScan" and flat.get("resource_path"):
            resources.append({"name": flat["resource_path"], "role_id": OCSF_RESOURCE_ROLE_ID_TARGET})
        elif flat.get("process_info") and event_type in {"Detection", "Detection_add"}:
            pid = flat["process_info"].get("pid") or flat["process_info"].get("process_id")
            resources.append({"name": f"pid:{pid}", "role_id": OCSF_RESOURCE_ROLE_ID_TARGET, "type": "process"})

    # Optional: malware (for Detection/Detection_add with signature)
    malware_list: List[Dict[str, Any]] = []
    if event_type in {"Detection", "Detection_add"} and flat.get("av_signature"):
        category = (flat.get("detection_category") or "Unknown").strip()
        classification_ids = [DEFENDER_CATEGORY_TO_MALWARE_CLASSIFICATION.get(category, 99)]
        malware_list.append({
            "name": flat.get("av_signature"),
            "uid": flat.get("av_signature"),
            "provider": "Microsoft Defender",
            "classification_ids": classification_ids,
        })

    # severity_id: higher for detection-like events
    is_alertable = True
    severity_id = OCSF_SEVERITY_ID_HIGH if is_alertable else OCSF_SEVERITY_ID_INFORMATIONAL

    ocsf: Dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID_DETECTION_FINDING,
        "type_uid": type_uid,
        "activity_id": activity_id,
        "category_uid": OCSF_CATEGORY_UID_FINDINGS,
        "severity_id": severity_id,
        "time": time_ms,
        "finding_info": finding_info,
        "message": message,
        "device": device,
        "unmapped": unmapped,
        "metadata": metadata,
        "is_alert": is_alertable,
        "status_id": OCSF_STATUS_ID_NEW,
    }
    if is_alertable:
        ocsf["impact_id"] = OCSF_IMPACT_ID_HIGH
    if resources:
        ocsf["resources"] = resources
    if malware_list:
        ocsf["malware"] = malware_list
    if observables_list:
        ocsf["observables"] = observables_list
    # Top-level file object (Detection Finding): when file_path present
    fp = flat.get("file_path")
    if fp and event_type in {"Detection", "Detection_add", "MiniFilterBlocked", "ResourceScan"}:
        ocsf["file"] = _file_object_from_path(fp)
    # Top-level process: from process_name/process_id (e.g. MiniFilterBlocked, EMS) or from process_info (Detection with detection_type process)
    if flat.get("process_name") or flat.get("process_id"):
        ocsf["process"] = {
            "name": flat.get("process_name") or "unknown",
            "pid": flat.get("process_id"),
        }
    elif event_type in {"Detection", "Detection_add"} and flat.get("process_info"):
        pi = flat["process_info"]
        pid = pi.get("pid") or pi.get("process_id")
        name = flat.get("process_image_name") or "unknown"
        if name and isinstance(name, str):
            name = name.strip() or "unknown"
        ocsf["process"] = {
            "name": name,
            "pid": pid,
        }
        process_start = pi.get("process_start")
        if process_start is not None:
            ct_ms = _filetime_to_unix_ms(process_start)
            if ct_ms is not None:
                ocsf["process"]["created_time"] = ct_ms
    # Evidences (Detection Finding): file or process target when present
    evidences_list: List[Dict[str, Any]] = []
    if ocsf.get("file"):
        evidences_list.append({"file": ocsf["file"]})
    if ocsf.get("process") and event_type in {"Detection", "Detection_add"}:
        evidences_list.append({"process": ocsf["process"]})
    if evidences_list:
        ocsf["evidences"] = evidences_list
    return ocsf


class MPLogParser(BaseParser):
    """Base parser for Windows Defender MP Logs."""
    
    INDEX_NAME = "defender"
    
    def parse(self, input_file: Path, output_file: Path) -> ParserResult:
        """Parse MP log file."""
        try:
            # Check file type
            is_mplog = input_file.name.startswith("MPLog-")
            is_mpdetection = input_file.name.startswith("MPDetection-")
            
            if not (is_mplog or is_mpdetection):
                logger.info(f"Skipping unknown file type: {input_file.name}")
                return ParserResult(success=True, parsed_data={"total_records": 0})
            
            total_start_time = perf_counter()
            total_records = 0
            failed_records = 0
            
            # Extract case and system names (honors worker context override)
            case_name, system_name = extract_case_system_from_paths(input_file, output_file)
            
            # In-memory OCSF path (no temp file) - log so we can confirm worker runs this code
            logger.info(
                "MPLogParser.parse() using in-memory OCSF list (module=%s)",
                __file__,
            )
            
            # Create a temporary JSONL file for processed events
            ocsf_records: List[Dict[str, Any]] = []
            content = self._read_file_content(input_file)
            
            # Process the content
            previous_lines = []
            for line in content:
                try:
                    record = None
                    if is_mplog:
                        # Process MPLog events
                        record = self.parse_line(line.strip(), previous_lines)
                        if record:
                            record["log_type"] = "mplog"
                            record["artifact_type"] = "mplog"
                    elif is_mpdetection:
                        # Process MPDetection events
                        record = self.parse_detection_line(line.strip())
                        if record:
                            record["log_type"] = "detection"
                            record["artifact_type"] = "mplog"
                    
                    if record:
                        total_records += 1
                        ocsf_record = _flat_to_ocsf(record, record["log_type"])
                        ocsf_records.append(ocsf_record)
                        previous_lines = []  # Clear buffer after successful parse
                    elif is_mplog:  # Only buffer lines for MPLog multi-line events
                        previous_lines.append(line.strip())
                        if len(previous_lines) > 100:
                            previous_lines.pop(0)
                            
                except Exception as e:
                    logger.error(f"Failed to parse line: {line}. Error: {e}")
                    failed_records += 1
            
            # Send OCSF records in-memory (no temp file) so worker indexes exactly what we built
            if total_records > 0:
                success, stats = self.process_to_elasticsearch(
                    ocsf_records,
                    case_name,
                    system_name,
                    from_string=True,
                )
            else:
                success = True
                stats = {}
            
            total_time = perf_counter() - total_start_time
            stats.update({
                "total_records": total_records,
                "failed_records": failed_records,
                "total_time": str(timedelta(seconds=total_time)),
                "records_per_second": f"{total_records/total_time:.2f}" if total_time > 0 else "0.00"
            })
            return ParserResult(
                success=success,
                parsed_data=stats
            )
                
        except Exception as e:
            logger.error(f"Error parsing MP log: {e}", exc_info=True)
            return ParserResult(success=False, error=str(e))

    def _read_file_content(self, input_file: Path) -> List[str]:
        """Helper method to read file content with different encodings."""
        encodings = ['utf-8', 'utf-16', 'utf-16le', 'utf-16be', 'ascii', 'iso-8859-1']
        
        for encoding in encodings:
            try:
                with open(input_file, 'r', encoding=encoding) as f:
                    return f.readlines()
            except UnicodeDecodeError:
                continue
        
        # If all encodings fail, try binary read
        with open(input_file, 'rb') as f:
            return f.read().decode('iso-8859-1').splitlines()

    def _determine_log_type(self, filename: str) -> str:
        """Determine MP log type from filename."""
        match = re.match(r"MP(Detection|Operational|Diagnostic)", filename)
        return match.group(1).lower() if match else "unknown"

    def get_index_mapping(self) -> Dict:
        """Return the Elasticsearch mapping (OCSF structure)."""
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
                    "message": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "is_alert": {"type": "boolean"},
                    "status_id": {"type": "integer"},
                    "impact_id": {"type": "integer"},
                    "process": {
                        "properties": {
                            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "cmd_line": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "command_line": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "pid": {"type": "keyword"},
                            "created_time": {"type": "long"},
                        }
                    },
                    "device": {
                        "properties": {
                            "name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "type_id": {"type": "integer"},
                        }
                    },
                    "finding_info": {
                        "properties": {
                            "uid": {"type": "keyword"},
                            "title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "desc": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                        }
                    },
                    "finding": {
                        "properties": {
                            "title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "desc": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                        }
                    },
                    "resources": {"type": "object", "enabled": True},
                    "malware": {"type": "object", "enabled": True},
                    "observables": {"type": "object", "enabled": True},
                    "file": {
                        "properties": {
                            "path": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                            "name": {"type": "keyword"},
                            "type_id": {"type": "integer"},
                        }
                    },
                    "evidences": {"type": "object", "enabled": True},
                    "actor": {"type": "object", "enabled": True},
                    "unmapped": {"type": "object", "enabled": True},
                    "metadata": {"type": "object", "enabled": True},
                }
            }
        }

    def parse_line(self, line: str, previous_lines: List[str] = None) -> Dict:
        """Parse a single line or multi-line event."""
        # Define patterns for different MPLog events
        patterns = {
            'EstimatedImpact': r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3})\s+ProcessImageName:\s*(.*?)(?=,\s*Pid:)",
            'MiniFilterBlocked': r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z).*\[Mini-filter\] (Blocked file): (.+) (Process): (.+), (Status): (.+)',
            'UnsuccessfulScan': r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z).*\[Mini-filter\] (Unsuccessful scan status): (.+)',
            'ExclusionList': r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z) (\[Exclusion\]) (.+) -> (.+)',
            'CommandLine': r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3})\s+Engine:command line reported as lowfi: (.+)',
            'OriginalFilename': r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z).*(original file name) "(.*)" (for) "(.*)", (hr)=(\w*)',
            'EMS': r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z).*(process): (\w*) (pid): (\d*), (sigseq): (\w*)',
            'ResourceScan': r'Begin Resource Scan(?:.*\n)+?End Scan',
            'BMTelemetry': r'BEGIN BM telemetry(?:.*\n)+?END BM telemetry',
            'ThreatActions': r'Beginning threat actions(?:.*\n)+?Finished threat actions',
            'RTPPerf': r'[*]{28}RTP Perf Log[*]{27}(?:.*\n)+?[*]{26}END RTP Perf Log[*]{25}'
        }

        # Handle EMS detection events with explicit malware signatures
        if "Engine:EMS detection:" in line:
            ems_pattern = (
                r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z)\s+'
                r'Engine:EMS detection:\s*([^,]+),\s*sigseq=([^,]+),\s*pid=(\d+)'
            )
            ems_match = re.match(ems_pattern, line)
            if ems_match:
                timestamp, signature, sigseq, pid = ems_match.groups()
                # Reuse detection signature parsing to derive category/platform/name when possible
                detection_category = None
                detection_platform = None
                detection_name = None
                sig_pattern = r"([^:]+):([^/]+)/([^\s,]+)"
                sig_match = re.match(sig_pattern, signature)
                if sig_match:
                    detection_category, detection_platform, detection_name = sig_match.groups()
                record: Dict[str, Any] = {
                    "@timestamp": timestamp,
                    "event_type": "EMS",
                    "ems_detection": True,
                    "av_signature": signature,
                    "sig_seq": sigseq,
                    "process_id": pid,
                    "message": line.split("Engine:EMS detection:", 1)[-1].strip(),
                }
                if detection_category:
                    record["detection_category"] = detection_category
                if detection_platform:
                    record["detection_platform"] = detection_platform
                if detection_name:
                    record["detection_name"] = detection_name
                return record

        # At the start of parse_line method, add debug for CommandLine pattern matching
        if "Engine:command line" in line:
            logger.debug(f"Found potential CommandLine event: {line}")
            match = re.match(patterns['CommandLine'], line)
            if match:
                logger.debug(f"CommandLine pattern matched: {match.groups()}")
            else:
                logger.debug("CommandLine pattern did not match")

        # Handle multi-line events first
        if previous_lines:
            full_text = '\n'.join(previous_lines + [line])
            for event_type in ['BMTelemetry', 'ResourceScan', 'ThreatActions', 'RTPPerf']:
                match = re.search(patterns[event_type], full_text)
                if match:
                    if event_type == 'BMTelemetry':
                        entries = self._parse_bm_telemetry(match.group(0))
                        if entries:
                            logger.debug(f"Parsed BMTelemetry event: {entries}")
                            
                            # Always use CreationTime for BMTelemetry events
                            if 'creationtime' in entries:
                                try:
                                    creation_time = datetime.strptime(entries['creationtime'], '%m-%d-%Y %H:%M:%S')
                                    timestamp = creation_time.isoformat()
                                    record = {
                                        "@timestamp": timestamp,
                                        "event_type": "BMTelemetry",
                                        **entries
                                    }
                                    logger.debug(f"Created BMTelemetry record: {record}")
                                    return record
                                except ValueError:
                                    logger.warning(f"Failed to parse CreationTime: {entries['creationtime']}")
                            else:
                                logger.warning("BMTelemetry event missing CreationTime field")
                        else:
                            logger.warning("Failed to parse BMTelemetry entries")
                    elif event_type == 'ResourceScan':
                        logger.debug(f"Found potential ResourceScan event in text: {full_text[:200]}...")  # Show first 200 chars
                        entries = self._parse_resource_scan(match.group(0))
                        if entries:
                            logger.debug(f"Found ResourceScan event: {entries}")
                            # Always use Start Time for ResourceScan events
                            if 'start_time' in entries:
                                record = {
                                    "@timestamp": entries['start_time'],
                                    "event_type": "ResourceScan",
                                    **entries
                                }
                                logger.debug(f"Created ResourceScan record: {record}")
                                return record
                            else:
                                logger.warning("ResourceScan event missing Start Time field")
                                logger.debug(f"Available fields: {list(entries.keys())}")
                                return None

        # Handle EstimatedImpact events
        if "EstimatedImpact:" in line and "ProcessImageName:" in line:
            match = re.match(patterns['EstimatedImpact'], line)
            if match:
                timestamp, process_name = match.groups()
                record = {
                    "@timestamp": timestamp,
                    "event_type": "EstimatedImpact",
                    "process_image_name": process_name.strip()
                }
                
                # Extract the rest of the fields
                parts = [p.strip() for p in line[line.find("Pid:"):].split(",")]
                for part in parts:
                    if ": " not in part:
                        continue
                    
                    key, value = part.split(": ", 1)
                    if key == "Pid":
                        record["process_id"] = value
                    elif key == "TotalTime":
                        record["total_time"] = int(value)
                    elif key == "Count":
                        record["scan_count"] = int(value)
                    elif key == "MaxTime":
                        record["max_time"] = int(value)
                    elif key == "MaxTimeFile":
                        record["max_time_file"] = value
                    elif key == "EstimatedImpact":
                        record["estimated_impact"] = value
                        try:
                            record["impact_percentage"] = float(value.rstrip('%'))
                        except ValueError:
                            record["impact_percentage"] = 0.0
                
                return record

        # Try to match other single-line event types
        for event_type, pattern in patterns.items():
            if event_type in ['BMTelemetry', 'ResourceScan', 'ThreatActions', 'RTPPerf']:
                continue
            
            match = re.match(pattern, line)
            if match:
                groups = match.groups()
                record = {
                    "@timestamp": groups[0],
                    "event_type": event_type
                }
                
                # Handle specific event types
                if event_type == 'CommandLine':
                    # Extract executable and command from the full command line
                    full_command = groups[1]
                    executable = full_command.split('(')[0] if '(' in full_command else full_command
                    command = full_command[full_command.find('(')+1:full_command.rfind(')')] if '(' in full_command else ''
                    
                    logger.debug(f"Found CommandLine event - Full command: {full_command}")
                    logger.debug(f"Parsed executable: {executable}")
                    logger.debug(f"Parsed command: {command}")
                    
                    record = {
                        "@timestamp": groups[0],
                        "event_type": "CommandLine",  # Make sure event_type is consistent
                        "engine": "command line",
                        "message": "reported as lowfi",
                        "executable": executable,
                        "command": command,
                        "full_command": full_command
                    }
                    
                    logger.debug(f"Created CommandLine record: {record}")
                    return record
                elif event_type == 'MiniFilterBlocked':
                    record.update({
                        "file_path": groups[2],
                        "process_name": groups[4],
                        "status": groups[6]
                    })
                elif event_type == 'ExclusionList':
                    record.update({
                        "path_with_drive": groups[2],
                        "path_with_device": groups[3]
                    })
                elif event_type == 'OriginalFilename':
                    record.update({
                        "original_filename": groups[2],
                        "full_path": groups[3],
                        "hr_code": groups[5]
                    })
                elif event_type == 'EMS':
                    record.update({
                        "process_name": groups[2],
                        "process_id": groups[4],
                        "sig_seq": groups[6]
                    })
                
                return record

        return None

    def _parse_bm_telemetry(self, text: str) -> Dict:
        """Parse BM telemetry content into structured data."""
        entries = {}
        entry_pattern = re.compile(r'^([\w -]+):(.+)$', re.MULTILINE)
        
        for key, value in re.findall(entry_pattern, text):
            key = key.strip()
            value = value.strip()
            
            if key == "ProcessCreationTime":
                entries["process_creation_time"] = self.filetime_to_dt(int(value))
            elif key == "Operations":
                # Handle operations field specially
                if value == "None":
                    entries["operations"] = []
                else:
                    # Split by comma and remove empty entries
                    entries["operations"] = [op.strip() for op in value.split(',') if op.strip()]
            elif key == "Taint Info":
                # Parse taint info into structured data
                taint_parts = [p.strip() for p in value.split(';')]
                taint_info = {}
                
                for part in taint_parts:
                    if not part:
                        continue
                    
                    if ':' in part:
                        k, v = part.split(':', 1)
                        k = k.strip()
                        v = v.strip()
                        
                        if k == "Parents":
                            # Parse parents into array of objects
                            parents = []
                            # Split by comma but handle the case where there might be commas in paths
                            parent_entries = [p for p in v.split(',') if p.strip() and p.count(':') >= 2]
                            
                            for parent in parent_entries:
                                try:
                                    # Find the last two colons to split properly
                                    last_colon = parent.rindex(':')
                                    second_last_colon = parent.rindex(':', 0, last_colon)
                                    
                                    path = parent[:second_last_colon].strip()
                                    pid = int(parent[second_last_colon + 1:last_colon])
                                    depth = int(parent[last_colon + 1:])
                                    
                                    parents.append({
                                        "path": path,
                                        "pid": pid,
                                        "depth": depth
                                    })
                                except (ValueError, IndexError) as e:
                                    logger.warning(f"Malformed parent entry: {parent} - Error: {e}")
                                    continue
                            
                            if parents:  # Only add if we have valid parents
                                taint_info["parents"] = parents
                        else:
                            taint_info[k.lower()] = v
                    else:
                        # Handle key-only fields like "Friendly: Y"
                        try:
                            k, v = part.split(' ', 1)
                            taint_info[k.lower()] = v
                        except ValueError:
                            continue
                
                entries["taint_info"] = taint_info
                
                # Extract only is_friendly as a top-level field
                if "friendly" in taint_info:
                    entries["is_friendly"] = taint_info["friendly"] == "Y"
            else:
                entries[key.lower().replace(' ', '_')] = value
        
        return entries

    def _parse_resource_scan(self, text: str) -> Dict:
        """Parse Resource Scan content into structured data."""
        entries = {}
        entry_pattern = re.compile(r'^([\w -]+):(.+)$', re.MULTILINE)
        
        logger.debug(f"Parsing ResourceScan text:\n{text}")
        
        # First verify we have a complete event
        if not (text.startswith('Begin Resource Scan') and text.endswith('End Scan')):
            logger.warning("Incomplete ResourceScan event")
            return None
        
        # Extract the content between Begin and End
        content = text.replace('Begin Resource Scan\n', '').replace('\nEnd Scan', '')
        logger.debug(f"ResourceScan content:\n{content}")
        
        for key, value in re.findall(entry_pattern, content):
            key = key.strip()
            value = value.strip()
            
            logger.debug(f"ResourceScan field - Key: '{key}', Value: '{value}'")
            
            # Convert specific fields to appropriate types
            if key == 'Start Time':
                try:
                    # Convert MM-DD-YYYY HH:MM:SS to ISO format
                    dt = datetime.strptime(value, '%m-%d-%Y %H:%M:%S')
                    entries['start_time'] = dt.isoformat()
                except ValueError:
                    logger.warning(f"Failed to parse Start Time: {value}")
                    entries['start_time'] = value
            elif key in ['Result Count', 'Number of Resources', 'Severity']:
                try:
                    entries[key.lower().replace(' ', '_')] = int(value)
                except ValueError:
                    logger.warning(f"Failed to convert {key} value '{value}' to int")
                    entries[key.lower().replace(' ', '_')] = value
            else:
                entries[key.lower().replace(' ', '_')] = value
        
        if not entries:
            logger.warning("No fields parsed from ResourceScan event")
        else:
            logger.debug(f"Parsed ResourceScan entries: {entries}")
        
        return entries

    def filetime_to_dt(self, ft: int) -> str:
        """Converts a Windows FILETIME to ISO format datetime string."""
        EPOCH_AS_FILETIME = 116444736000000000  # January 1, 1970 as MS file time
        us = (ft - EPOCH_AS_FILETIME) // 10
        return (datetime(1970, 1, 1) + timedelta(microseconds=us)).isoformat()

    def parse_detection_line(self, line: str) -> Dict:
        """Parse a line from MPDetection log."""
        # Basic line pattern
        pattern = r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3})\s+(\w+)(?:\s+(.*))"
        match = re.match(pattern, line)
        
        if not match:
            return None
        
        timestamp, event_type, details = match.groups()
        
        record = {
            "@timestamp": timestamp,
            "event_type": event_type.title()
        }
        
        # Parse based on event type (still use uppercase for comparison)
        if event_type in ["DETECTION", "DETECTION_ADD"]:
            # Split signature from details
            sig_pattern = r"([^:]+):([^/]+)/([^\s]+)(?:!ml)?\s+(.+)"
            sig_match = re.match(sig_pattern, details)
            
            if sig_match:
                category, platform, name, remaining = sig_match.groups()
                
                # Base detection info
                record.update({
                    "detection_category": category,    # e.g., "Ransom", "Behavior", "Trojan"
                    "detection_platform": platform,    # e.g., "Win64", "Win32"
                    "detection_name": name,           # e.g., "Ransomhub.B", "Commandrob.A"
                    "av_signature": f"{category}:{platform}/{name}"  # Full signature
                })
                
                # Parse file, process, or cmdline info
                if remaining.startswith("file:"):
                    record.update({
                        "detection_type": "file",
                        "file_path": remaining.replace("file:", "").strip()
                    })
                elif remaining.startswith("CmdLine:"):
                    record.update({
                        "detection_type": "cmdline",
                        "cmdline": remaining.replace("CmdLine:", "").strip()
                    })
                elif "process:" in remaining:
                    record["detection_type"] = "process"
                    
                    # Handle different process info formats
                    if "Unknown" in remaining:
                        # Format: behavior:process: Unknown, pid:4:145907140954799
                        pid_match = re.search(r"pid:(\d+):(\d+)", remaining)
                        if pid_match:
                            pid, process_id = pid_match.groups()
                            record["process_info"] = {
                                "pid": pid,
                                "process_id": process_id
                            }
                    else:
                        # Format: process:pid:100128,ProcessStart:132696072639875080
                        pid_match = re.search(r"pid:(\d+)(?:,ProcessStart:(\d+))?", remaining)
                        if pid_match:
                            pid, process_start = pid_match.groups()
                            record["process_info"] = {
                                "pid": pid,
                                "process_start": process_start
                            }
        
        elif event_type == "Version":
            # Parse version details
            version_parts = details.split(" ")
            version_info = {}
            for part in version_parts:
                if ":" in part:
                    key, value = part.split(" ", 1)
                    version_info[key.strip(":")] = value
            record["version_info"] = version_info
        
        elif event_type == "Service":
            # Parse service events
            if "started" in details:
                record.update({
                    "service_action": "started",
                    "message": details,
                })
                
                name_id_match = re.match(r"Service started - (.*?) \((.*?)\)", details)
                if name_id_match:
                    record.update({
                        "service_name": name_id_match.group(1),
                        "service_id": name_id_match.group(2)
                    })
                    
            elif "stopped" in details:
                record.update({
                    "service_action": "stopped",
                    "message": details,
                })
                
                exit_code_match = re.search(r"exit code (\d+)", details)
                if exit_code_match:
                    record["exit_code"] = int(exit_code_match.group(1))
        
        return record

    def prepare_actions(self, data: Any, case_name: str, system_name: str) -> List[Dict]:
        """Prepare bulk index actions from OCSF records. data can be a list of OCSF dicts (in-memory) or a path to JSONL file."""
        actions = []
        try:
            if isinstance(data, list):
                # In-memory list of OCSF records (preferred: no temp file)
                logger.info(
                    "MPLogParser.prepare_actions: data is list, len=%d, first doc keys=%s",
                    len(data),
                    sorted(data[0].keys()) if data else [],
                )
                for doc in data:
                    doc = dict(doc)
                    doc["type"] = "defender"
                    doc["case_name"] = case_name
                    doc["system_name"] = system_name
                    if doc.get("time"):
                        try:
                            ts_ms = int(doc["time"])
                            dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                            doc["@timestamp"] = dt.isoformat()
                        except (ValueError, TypeError, OSError):
                            doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                    else:
                        doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                    if doc.get("device") is None:
                        doc["device"] = {}
                    if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                        doc["device"]["name"] = system_name or "unknown"
                    actions.append({"_index": self.INDEX_NAME, "_source": doc})
            else:
                # Path to JSONL file (legacy - should not be used if parse() uses in-memory list)
                logger.warning(
                    "MPLogParser.prepare_actions: data is file path (legacy), not list - worker may be running old code"
                )
                with open(data, 'r') as f:
                    for line in f:
                        if not line.strip():
                            continue
                        doc = json.loads(line)
                        doc["type"] = "defender"
                        doc["case_name"] = case_name
                        doc["system_name"] = system_name
                        if doc.get("time"):
                            try:
                                ts_ms = int(doc["time"])
                                dt = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc)
                                doc["@timestamp"] = dt.isoformat()
                            except (ValueError, TypeError, OSError):
                                doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                        else:
                            doc["@timestamp"] = datetime.now(timezone.utc).isoformat()
                        if doc.get("device") is None:
                            doc["device"] = {}
                        if not doc["device"].get("name") or doc["device"].get("name") == "unknown":
                            doc["device"]["name"] = system_name or "unknown"
                        actions.append({"_index": self.INDEX_NAME, "_source": doc})
            logger.info(f"Prepared {len(actions)} actions for bulk indexing")
            return actions
        except Exception as e:
            logger.error(f"Error preparing actions: {e}")
            raise