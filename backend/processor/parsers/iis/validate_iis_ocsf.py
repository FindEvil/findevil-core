#!/usr/bin/env python3
"""Validate IIS OCSF samples (no Django required)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"

_ALLOWED_KINDS = frozenset({"access", "httperr"})
_ALLOWED_CLASSES = frozenset({4001, 4002})


def validate_via_pydantic(data: dict) -> bool:
    class_uid = data.get("class_uid")
    kind = (data.get("unmapped") or {}).get("record_kind")
    try:
        if class_uid == 4002:
            from ocsf.v1_7_0.events import HttpActivity

            HttpActivity.model_validate(data)
        elif class_uid == 4001:
            from ocsf.v1_7_0.events import NetworkActivity

            NetworkActivity.model_validate(data)
        else:
            print(f"Unsupported class_uid: {class_uid}", file=sys.stderr)
            return False
        print("✓ Validation passed (pydantic-ocsf)")
        return True
    except ImportError:
        print("pydantic-ocsf not installed; structural check only", file=sys.stderr)
        required = {
            "class_uid",
            "type_uid",
            "activity_id",
            "time",
            "unmapped",
            "metadata",
            "raw_data",
        }
        missing = required - set(data)
        if missing:
            print(f"Missing keys: {missing}", file=sys.stderr)
            return False
        if class_uid not in _ALLOWED_CLASSES:
            print(f"class_uid must be 4001 or 4002, got {class_uid}", file=sys.stderr)
            return False
        if kind not in _ALLOWED_KINDS:
            print(f"unmapped.record_kind must be access|httperr, got {kind}", file=sys.stderr)
            return False
        if class_uid == 4001 and kind != "httperr":
            print("Network Activity samples must use record_kind=httperr", file=sys.stderr)
            return False
        print("✓ Structural check passed")
        return True
    except Exception as exc:
        print(f"✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate IIS OCSF samples")
    parser.add_argument(
        "--no-api",
        action="store_true",
        help="Use pydantic-ocsf / structural check (default)",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Sample JSON files (default: samples/)",
    )
    args = parser.parse_args()
    paths = args.paths or sorted(SAMPLES_DIR.glob("*.json"))
    if not paths:
        print("No samples found", file=sys.stderr)
        return 1
    ok_all = True
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        print(path.name)
        ok_all = validate_via_pydantic(data) and ok_all
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
