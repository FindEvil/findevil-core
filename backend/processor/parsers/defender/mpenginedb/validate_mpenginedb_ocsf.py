#!/usr/bin/env python3
"""Validate MpEngineDb OCSF samples (one per class; no Django required)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLES = (
    Path(__file__).resolve().parent / "samples" / "sample_mpenginedb_detection_ocsf.json",
    Path(__file__).resolve().parent / "samples" / "sample_mpenginedb_file_ocsf.json",
    Path(__file__).resolve().parent / "samples" / "sample_mpenginedb_process_ocsf.json",
)

REQUIRED = {"class_uid", "type_uid", "activity_id", "category_uid", "time", "unmapped", "metadata"}


def validate_via_pydantic(data: dict) -> bool:
    class_uid = data.get("class_uid")
    try:
        if class_uid == 2004:
            from ocsf.v1_7_0.events import DetectionFinding

            DetectionFinding.model_validate(data)
        elif class_uid == 1001:
            from ocsf.v1_7_0.events import FileActivity

            FileActivity.model_validate(data)
        elif class_uid == 1007:
            from ocsf.v1_7_0.events import ProcessActivity

            ProcessActivity.model_validate(data)
        else:
            print(f"Unsupported class_uid {class_uid}", file=sys.stderr)
            return False
        print(f"✓ Validation passed (pydantic-ocsf) class_uid={class_uid}")
        return True
    except ImportError:
        missing = REQUIRED - set(data)
        if missing:
            print(f"Missing keys: {missing}", file=sys.stderr)
            return False
        kind = (data.get("unmapped") or {}).get("record_kind")
        if class_uid == 2004 and kind not in {"path_tag", "asr_rule_state"}:
            print(f"Unexpected detection record_kind {kind}", file=sys.stderr)
            return False
        if class_uid == 1001 and kind not in {"file_hashed", "lowfi_cloud_lookup"}:
            print(f"Unexpected file record_kind {kind}", file=sys.stderr)
            return False
        if class_uid == 1007 and kind not in {
            "rollback_tracked",
            "process_first_start",
            "process_monitored",
        }:
            print(f"Unexpected process record_kind {kind}", file=sys.stderr)
            return False
        if data.get("type_uid") != class_uid * 100 + data.get("activity_id"):
            print("type_uid does not match class_uid and activity_id", file=sys.stderr)
            return False
        print(f"✓ Structural check passed class_uid={class_uid} ({kind})")
        return True
    except Exception as exc:
        print(f"✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate MpEngineDb OCSF samples")
    parser.add_argument("--no-api", action="store_true", help="Use pydantic-ocsf / structural check")
    args = parser.parse_args()
    if not args.no_api:
        print("Use --no-api (schema.ocsf.io is not required for this validator).")
        sys.exit(1)
    ok = True
    seen: set[int] = set()
    for path in SAMPLES:
        data = json.loads(path.read_text(encoding="utf-8"))
        seen.add(int(data.get("class_uid") or 0))
        if not validate_via_pydantic(data):
            ok = False
    if seen != {2004, 1001, 1007}:
        print(f"Expected one sample per class 2004/1001/1007, saw {sorted(seen)}", file=sys.stderr)
        ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
