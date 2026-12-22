#!/usr/bin/env python3
"""Validate memory OCSF samples (process/network/module/suspicious; no Django)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLES = (
    Path(__file__).resolve().parent / "samples" / "sample_memory_process_ocsf.json",
    Path(__file__).resolve().parent / "samples" / "sample_memory_network_ocsf.json",
    Path(__file__).resolve().parent / "samples" / "sample_memory_module_ocsf.json",
    Path(__file__).resolve().parent / "samples" / "sample_memory_suspicious_ocsf.json",
)

REQUIRED_COMMON = {
    "class_uid",
    "type_uid",
    "activity_id",
    "category_uid",
    "kind",
    "capture_time_known",
    "unmapped",
    "metadata",
}


def _structural_ok(data: dict) -> bool:
    missing = REQUIRED_COMMON - set(data)
    if missing:
        print(f"Missing keys: {missing}", file=sys.stderr)
        return False
    class_uid = data.get("class_uid")
    kind = data.get("kind")
    if data.get("type_uid") != class_uid * 100 + data.get("activity_id"):
        print("type_uid does not match class_uid and activity_id", file=sys.stderr)
        return False
    unmapped = data.get("unmapped") or {}
    for key in ("kind", "image_sha256", "engine", "engine_version"):
        if key not in unmapped:
            print(f"Missing unmapped.{key}", file=sys.stderr)
            return False
    if kind == "process" and class_uid == 1007:
        if "process" not in data:
            print("process object required", file=sys.stderr)
            return False
    elif kind == "network" and class_uid == 4001:
        for key in ("process", "src_endpoint", "dst_endpoint", "connection_info"):
            if key not in data:
                print(f"{key} required for network", file=sys.stderr)
                return False
        if "state" not in unmapped:
            print("unmapped.state required for network", file=sys.stderr)
            return False
    elif kind == "module" and class_uid == 1005:
        for key in ("process", "actor", "module"):
            if key not in data:
                print(f"{key} required for module", file=sys.stderr)
                return False
    elif kind == "suspicious" and class_uid == 2004:
        for key in ("process", "finding_info"):
            if key not in data:
                print(f"{key} required for suspicious", file=sys.stderr)
                return False
        if "sign_type" not in unmapped:
            print("unmapped.sign_type required for suspicious", file=sys.stderr)
            return False
    else:
        print(f"Unexpected kind/class_uid {kind!r}/{class_uid}", file=sys.stderr)
        return False
    print(f"✓ Structural check passed class_uid={class_uid} ({kind})")
    return True


def validate_via_pydantic(data: dict) -> bool:
    class_uid = data.get("class_uid")
    try:
        if class_uid == 1007:
            from ocsf.v1_7_0.events import ProcessActivity

            ProcessActivity.model_validate(data)
        elif class_uid == 4001:
            from ocsf.v1_7_0.events import NetworkActivity

            NetworkActivity.model_validate(data)
        elif class_uid == 1005:
            from ocsf.v1_7_0.events import ModuleActivity

            ModuleActivity.model_validate(data)
        elif class_uid == 2004:
            from ocsf.v1_7_0.events import DetectionFinding

            DetectionFinding.model_validate(data)
        else:
            print(f"Unsupported class_uid {class_uid}", file=sys.stderr)
            return False
        print(f"✓ Validation passed (pydantic-ocsf) class_uid={class_uid}")
        return True
    except ImportError:
        return _structural_ok(data)
    except Exception as exc:
        print(f"✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate memory OCSF samples")
    parser.add_argument(
        "--no-api", action="store_true", help="Use pydantic-ocsf / structural check"
    )
    args = parser.parse_args()
    if not args.no_api:
        print("Use --no-api (schema.ocsf.io is not required for this validator).")
        sys.exit(1)
    ok = True
    for path in SAMPLES:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not validate_via_pydantic(data):
            ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
