#!/usr/bin/env python3
"""
Optional validation script for EVTX OCSF records.

Validates sample OCSF documents against OCSF 1.7.x structure and optional pydantic-ocsf
models (Authentication, RdpActivity, EventLogActivity, WindowsServiceActivity).

Usage:
  python validate_evtx_ocsf.py
  python validate_evtx_ocsf.py --file sample.json
  python validate_evtx_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Type

REQUIRED_TOP_LEVEL = {"class_uid", "type_uid", "metadata", "unmapped"}
REQUIRED_METADATA = {"version", "product", "mapping_version"}
REQUIRED_UNMAPPED_EVTX = {"channel", "event_id", "time_status"}

CLASS_UID_AUTH = 3002
CLASS_UID_NETWORK = 4001
CLASS_UID_DNS = 4003
CLASS_UID_RDP = 4005
CLASS_UID_FILE = 1001
CLASS_UID_EVENT_LOG = 1008
CLASS_UID_PROCESS = 1007
CLASS_UID_SCRIPT = 1009
CLASS_UID_DETECTION = 2004
CLASS_UID_WIN_REG = 201001
CLASS_UID_WIN_SVC = 201004
VALID_CLASS_UIDS = (
    CLASS_UID_AUTH,
    CLASS_UID_NETWORK,
    CLASS_UID_DNS,
    CLASS_UID_RDP,
    CLASS_UID_FILE,
    CLASS_UID_EVENT_LOG,
    CLASS_UID_PROCESS,
    CLASS_UID_SCRIPT,
    CLASS_UID_DETECTION,
    CLASS_UID_WIN_REG,
    CLASS_UID_WIN_SVC,
)

CLASS_TO_MODEL: Dict[int, str] = {
    CLASS_UID_AUTH: "Authentication",
    CLASS_UID_NETWORK: "NetworkActivity",
    CLASS_UID_DNS: "DnsActivity",
    CLASS_UID_RDP: "RdpActivity",
    CLASS_UID_FILE: "FileActivity",
    CLASS_UID_EVENT_LOG: "EventLogActivity",
    CLASS_UID_PROCESS: "ProcessActivity",
    CLASS_UID_SCRIPT: "ScriptActivity",
    CLASS_UID_DETECTION: "DetectionFinding",
    CLASS_UID_WIN_REG: "WinRegistryActivity",
    CLASS_UID_WIN_SVC: "WindowsServiceActivity",
}


def validate_ocsf_record(doc: Dict[str, Any], strict: bool = False) -> List[str]:
    """Validate a single OCSF record for EVTX. Returns list of error messages (empty if valid)."""
    errors: List[str] = []

    for key in REQUIRED_TOP_LEVEL:
        if key not in doc:
            errors.append(f"Missing required field: {key}")
            continue
        if key == "metadata" and not isinstance(doc.get("metadata"), dict):
            errors.append("metadata must be an object")
        if key == "unmapped" and not isinstance(doc.get("unmapped"), dict):
            errors.append("unmapped must be an object")

    if "class_uid" in doc:
        cu = doc["class_uid"]
        if cu not in VALID_CLASS_UIDS:
            errors.append(
                f"class_uid should be one of {VALID_CLASS_UIDS}, got {cu}"
            )

    unmapped = doc.get("unmapped") or {}
    time_status = unmapped.get("time_status")
    if time_status not in ("ok", "missing", "invalid"):
        errors.append(f"unmapped.time_status must be ok|missing|invalid, got {time_status!r}")

    if time_status == "ok":
        t = doc.get("time")
        if not isinstance(t, (int, float)) or t <= 0:
            errors.append("time must be a positive number (Unix ms) when time_status is ok")
    elif "time" in doc and doc["time"] is not None:
        errors.append("time must be omitted when time_status is not ok")

    meta = doc.get("metadata") or {}
    for key in REQUIRED_METADATA:
        if key not in meta:
            errors.append(f"metadata missing: {key}")

    for key in REQUIRED_UNMAPPED_EVTX:
        if key not in unmapped:
            errors.append(f"unmapped missing: {key}")

    if strict:
        cu = doc.get("class_uid")
        if cu in (CLASS_UID_AUTH, CLASS_UID_RDP) and "device" not in doc:
            errors.append("device is required for Authentication/RDP")
        if cu == CLASS_UID_WIN_SVC and "win_service" not in doc:
            errors.append("win_service is required for Windows Service Activity")
        if cu == CLASS_UID_DETECTION and "finding_info" not in doc:
            errors.append("finding_info is required for Detection Finding")
        if doc.get("actor") and "user" in (doc.get("actor") or {}):
            actor_user = doc["actor"].get("user") or {}
            if "name" not in actor_user and "uid" not in actor_user:
                errors.append("actor.user.name or actor.user.uid required when actor is set")

    return errors


def validate_via_pydantic(doc: Dict[str, Any]) -> Tuple[bool, str]:
    """Validate using pydantic-ocsf when installed."""
    class_uid = doc.get("class_uid")
    model_name = CLASS_TO_MODEL.get(class_uid) if isinstance(class_uid, int) else None
    if not model_name:
        return True, "skipped (no pydantic model for class)"

    try:
        import ocsf.v1_7_0.events as events  # type: ignore

        model_cls = getattr(events, model_name, None)
        if model_cls is None:
            return True, f"skipped (model {model_name} not in pydantic-ocsf)"
        model_cls.model_validate(doc)
        return True, f"pydantic-ocsf {model_name}"
    except ImportError:
        return True, "skipped (pydantic-ocsf not installed)"
    except Exception as e:
        return False, str(e)


def validate_via_api(api_url: str, data: dict) -> bool:
    try:
        import urllib.request

        req = urllib.request.Request(
            api_url,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode())
            print(json.dumps(result, indent=2))
            return True
    except Exception as e:
        print(f"API validation failed: {e}", file=sys.stderr)
        return False


def validate_file(path: Path, strict: bool = False) -> tuple[int, int]:
    """Validate records in a JSON or JSONL file. Returns (valid_count, invalid_count)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    valid = 0
    invalid = 0
    for line in text.strip().split("\n"):
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            doc = json.loads(text)
            lines = [doc]
            break
        else:
            lines = [json.loads(l) for l in text.strip().split("\n") if l.strip()]
            break

    for doc in lines:
        errs = validate_ocsf_record(doc, strict=strict)
        ok, pyd_msg = validate_via_pydantic(doc)
        if errs or not ok:
            invalid += 1
            print(f"INVALID: {errs or pyd_msg}")
        else:
            valid += 1
            print(f"OK ({pyd_msg})")
    return valid, invalid


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate EVTX OCSF records")
    parser.add_argument("--file", type=Path, help="JSON or JSONL file to validate")
    parser.add_argument("--strict", action="store_true", help="Strict validation")
    parser.add_argument("--api-url", type=str, help="schema.ocsf.io validate API URL")
    args = parser.parse_args()

    if args.file:
        valid, invalid = validate_file(args.file, strict=args.strict)
        sys.exit(0 if invalid == 0 else 1)

    sample = {
        "class_uid": 4005,
        "type_uid": 400501,
        "activity_id": 1,
        "category_uid": 4,
        "severity_id": 1,
        "time": 1704192686000,
        "device": {"name": "host", "type_id": 0},
        "unmapped": {"channel": "Security", "event_id": 4624, "time_status": "ok"},
        "metadata": {
            "version": "1.7.0",
            "mapping_version": "2.0",
            "product": {"name": "FindEvil EVTX Parser", "version": "1.0"},
            "profiles": ["host"],
        },
    }
    errs = validate_ocsf_record(sample, strict=args.strict)
    if errs:
        print("Sample validation failed:", errs)
        sys.exit(1)
    if args.api_url:
        if not validate_via_api(args.api_url, sample):
            sys.exit(1)
    ok, msg = validate_via_pydantic(sample)
    if not ok:
        print("Pydantic validation failed:", msg)
        sys.exit(1)
    print(f"Sample validation passed ({msg})")


if __name__ == "__main__":
    main()
