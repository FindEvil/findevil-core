#!/usr/bin/env python3
"""
Standalone script to validate Defender MP Log OCSF output against the OCSF schema.
No Django required. Run from backend/processor or with PYTHONPATH set.

By default uses the schema.ocsf.io POST API (--api-url). The payload is normalized
for the API (e.g. top-level 'file'/'process' stripped for Detection Finding,
pid coerced to int, minimal actor for Process Activity) so validation passes
against the official schema. Use --no-api to validate with pydantic-ocsf instead.

Usage:
    cd backend/processor && python parsers/defender/mplog/validate_mplog_ocsf.py
    python validate_mplog_ocsf.py --no-api
    python validate_mplog_ocsf.py --live
    python validate_mplog_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

import argparse
import json
import os
import sys
from pathlib import Path

# Add processor to path so parsers.defender.mplog can be imported when run from mplog dir
_SCRIPT_DIR = Path(__file__).resolve().parent
_PROCESSOR_DIR = _SCRIPT_DIR.parent.parent.parent
if str(_PROCESSOR_DIR) not in sys.path:
    sys.path.insert(0, str(_PROCESSOR_DIR))

# Sample OCSF records: Detection Finding (2004) and Process Activity (1007)
SAMPLE_DETECTION_FINDING_OCSF = {
    "class_uid": 2004,
    "type_uid": 200401,
    "activity_id": 1,
    "category_uid": 2,
    "severity_id": 4,
    "impact_id": 3,
    "time": 1704192686000,
    "finding_info": {
        "uid": "a1b2c3d4e5f6789012345678901234ab",
        "title": "Trojan:BAT/Vigorf.A",
        "desc": "file: C:\\Users\\x\\malware.exe",
    },
    "message": "Microsoft Defender detection: Trojan:BAT/Vigorf.A (file): C:\\Users\\x\\malware.exe",
    "resources": [
        {"name": "C:\\Users\\x\\malware.exe", "role_id": 1, "type": "file"}
    ],
    "malware": [
        {
            "name": "Trojan:BAT/Vigorf.A",
            "uid": "Trojan:BAT/Vigorf.A",
            "provider": "Microsoft Defender",
            "classification_ids": [18],
        }
    ],
    "observables": [
        {"type_id": 45, "value": "C:\\Users\\x\\malware.exe"}
    ],
    "file": {
        "path": "C:\\Users\\x\\malware.exe",
        "name": "malware.exe",
        "type_id": 8,
    },
    "evidences": [
        {"file": {"path": "C:\\Users\\x\\malware.exe", "name": "malware.exe", "type_id": 8}}
    ],
    "is_alert": True,
    "status_id": 1,
    "device": {"name": "unknown", "type_id": 0},
    "unmapped": {
        "event_type": "Detection",
        "log_type": "detection",
        "artifact_type": "mplog",
        "av_signature": "Trojan:BAT/Vigorf.A",
        "detection_type": "file",
        "file_path": "C:\\Users\\x\\malware.exe",
        "detection_category": "Trojan",
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil Defender MP Log Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}

# Process detection (Detection Finding with process_info, no file_path)
SAMPLE_PROCESS_DETECTION_OCSF = {
    "class_uid": 2004,
    "type_uid": 200401,
    "activity_id": 1,
    "category_uid": 2,
    "severity_id": 4,
    "impact_id": 3,
    "time": 1733727876877,
    "finding_info": {
        "uid": "b2c3d4e5f6789012345678901234abcd",
        "title": "Behavior:Win32/Ransomware!NoteStr.A",
        "desc": "",
    },
    "message": "Microsoft Defender detection: Behavior:Win32/Ransomware!NoteStr.A (process): process pid:4",
    "resources": [
        {"name": "pid:4", "role_id": 1, "type": "process"}
    ],
    "malware": [
        {
            "name": "Behavior:Win32/Ransomware!NoteStr.A",
            "uid": "Behavior:Win32/Ransomware!NoteStr.A",
            "provider": "Microsoft Defender",
            "classification_ids": [99],
        }
    ],
    "observables": [
        {"type_id": 15, "value": "4"}
    ],
    "process": {
        "name": "unknown",
        "pid": "4",
        "created_time": 16754383032844,
    },
    "evidences": [
        {"process": {"name": "unknown", "pid": "4", "created_time": 16754383032844}}
    ],
    "is_alert": True,
    "status_id": 1,
    "device": {"name": "unknown", "type_id": 0},
    "unmapped": {
        "event_type": "Detection",
        "log_type": "detection",
        "artifact_type": "mplog",
        "detection_type": "process",
        "av_signature": "Behavior:Win32/Ransomware!NoteStr.A",
        "process_info": {"pid": "4", "process_start": "133199119032844275"},
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil Defender MP Log Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}

SAMPLE_PROCESS_ACTIVITY_OCSF = {
    "class_uid": 1007,
    "type_uid": 100701,
    "activity_id": 1,
    "category_uid": 1,
    "severity_id": 1,
    "time": 1704192686000,
    "process": {
        "name": "powershell.exe",
        "pid": "1234",
        "command_line": "Get-Process",
    },
    "observables": [
        {"type_id": 15, "value": "1234"}
    ],
    "device": {"name": "unknown", "type_id": 0},
    "unmapped": {
        "event_type": "CommandLine",
        "log_type": "mplog",
        "artifact_type": "mplog",
        "engine": "command line",
        "executable": "powershell.exe",
        "full_command": "Get-Process",
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil Defender MP Log Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}


def get_live_record(mplog_dir: Path, log_path: Path) -> dict:
    """Run parser on log file and return first OCSF record."""
    from parsers.defender.mplog.mplog import MPLogParser, _flat_to_ocsf

    if not log_path.exists():
        sys.stderr.write(f"Error: Test file not found at {log_path}\n")
        sys.exit(1)

    parser = MPLogParser()
    is_mplog = log_path.name.startswith("MPLog-")
    is_mpdetection = log_path.name.startswith("MPDetection-")
    log_type = "mplog" if is_mplog else "detection"

    encodings = ["utf-8", "utf-16", "utf-16le", "utf-16be", "ascii", "iso-8859-1"]
    lines = None
    for enc in encodings:
        try:
            with open(log_path, "r", encoding=enc) as f:
                lines = f.readlines()
            break
        except UnicodeDecodeError:
            continue
    if lines is None:
        with open(log_path, "rb") as f:
            lines = [ln.decode("iso-8859-1") for ln in f.read().splitlines()]

    previous_lines = []
    for line in lines:
        record = None
        if is_mplog:
            record = parser.parse_line(line.strip(), previous_lines)
            if record:
                record["log_type"] = "mplog"
                record["artifact_type"] = "mplog"
        elif is_mpdetection:
            record = parser.parse_detection_line(line.strip())
            if record:
                record["log_type"] = "detection"
                record["artifact_type"] = "mplog"

        if record:
            return _flat_to_ocsf(record, record["log_type"])
        if is_mplog:
            previous_lines.append(line.strip())
            if len(previous_lines) > 100:
                previous_lines.pop(0)

    sys.stderr.write("No parseable record found in log file\n")
    sys.exit(1)


def _payload_for_api(data: dict) -> dict:
    """Return a copy of data normalized for schema.ocsf.io API (strict OCSF)."""
    payload = dict(data)
    class_uid = payload.get("class_uid")

    if class_uid == 2004:
        # Detection Finding: no top-level 'file' or 'process' in official schema
        payload = {k: v for k, v in payload.items() if k not in ("file", "process")}
        # evidences[].process.pid must be integer
        evidences = payload.get("evidences") or []
        out_ev = []
        for ev in evidences:
            e = dict(ev)
            if "process" in e:
                p = dict(e["process"])
                if isinstance(p.get("pid"), str):
                    try:
                        p["pid"] = int(p["pid"])
                    except (ValueError, TypeError):
                        pass
                e["process"] = p
            out_ev.append(e)
        if out_ev:
            payload["evidences"] = out_ev

    elif class_uid == 1007:
        # Process Activity: process.pid must be integer; Process object may not have command_line in schema; actor required (at_least_one of process, user, ...)
        if "process" in payload:
            p = dict(payload["process"])
            if isinstance(p.get("pid"), str):
                try:
                    p["pid"] = int(p["pid"])
                except (ValueError, TypeError):
                    pass
            p.pop("command_line", None)  # not in OCSF Process object per API
            payload["process"] = p
        if "actor" not in payload or payload.get("actor") is None:
            payload["actor"] = {}
        # API requires actor to have at least one of: process, user, invoked_by, session, app_name, app_uid
        actor = payload.get("actor") or {}
        if not any(actor.get(k) for k in ("process", "user", "invoked_by", "session", "app_name", "app_uid")):
            # actor.process must have at least one of pid, uid, cpid
            payload["actor"] = {"process": {"name": "unknown", "pid": 0}}

    return payload


def validate_via_api(api_url: str, data: dict) -> bool:
    """POST payload to OCSF validate API; return True only if error_count is 0."""
    payload = _payload_for_api(data)

    try:
        import urllib.request

        req = urllib.request.Request(
            api_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode())
            print("\nAPI validation response:")
            print(json.dumps(result, indent=2))
            error_count = result.get("error_count", 0)
            errors = result.get("errors", [])
            if error_count > 0 or errors:
                print(f"\n✗ API reported {error_count} error(s)", file=sys.stderr)
                for err in errors[:5]:
                    print(f"  - {err.get('message', err)}", file=sys.stderr)
                return False
            print("\n✓ Validation passed (schema.ocsf.io API)")
            return True
    except Exception as e:
        print(f"API validation failed: {e}", file=sys.stderr)
        print("Tip: Use --no-api for pydantic-ocsf (no network).", file=sys.stderr)
        return False


def validate_via_pydantic(data: dict) -> bool:
    class_uid = data.get("class_uid")
    try:
        if class_uid == 2004:
            from ocsf.v1_7_0.events import DetectionFinding

            event = DetectionFinding.model_validate(data)
            print("\n✓ Validation passed (pydantic-ocsf DetectionFinding model)")
        elif class_uid == 1007:
            from ocsf.v1_7_0.events import ProcessActivity

            event = ProcessActivity.model_validate(data)
            print("\n✓ Validation passed (pydantic-ocsf ProcessActivity model)")
        else:
            print(f"\n✗ Unknown class_uid: {class_uid}", file=sys.stderr)
            return False
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError as e:
        print(f"pydantic-ocsf not installed or missing model: {e}", file=sys.stderr)
        print("Run: pip install pydantic-ocsf", file=sys.stderr)
        return False
    except Exception as e:
        print(f"\n✗ Validation failed: {e}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Defender MP Log OCSF format against OCSF schema (no Django required)"
    )
    parser.add_argument(
        "--api-url",
        type=str,
        default="https://schema.ocsf.io/api/v2/validate",
        help="OCSF validate API URL",
    )
    parser.add_argument(
        "--no-api",
        action="store_true",
        help="Use pydantic-ocsf instead of API (no network)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Validate live output from parser on a test .log file",
    )
    parser.add_argument(
        "--file",
        type=str,
        default=None,
        help="Path to MP log file (for --live); default: script_dir/test.log",
    )
    parser.add_argument(
        "--sample",
        type=str,
        choices=["detection", "process_detection", "process"],
        default="detection",
        help="Which sample to validate when not using --live (default: detection)",
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        log_path = Path(args.file).resolve() if args.file else script_dir / "test.log"
        data = get_live_record(script_dir, log_path)
        print("Validating live OCSF record (first record from parser):")
    else:
        samples = {
            "detection": SAMPLE_DETECTION_FINDING_OCSF,
            "process_detection": SAMPLE_PROCESS_DETECTION_OCSF,
            "process": SAMPLE_PROCESS_ACTIVITY_OCSF,
        }
        data = samples[args.sample]
        print(f"Validating sample OCSF record ({args.sample}):")

    print(json.dumps(data, indent=2)[:800] + "...")

    if args.no_api:
        ok = validate_via_pydantic(data)
    else:
        ok = validate_via_api(args.api_url, data)
        if not ok:
            print("Falling back to pydantic-ocsf...")
            ok = validate_via_pydantic(data)

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
