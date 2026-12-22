#!/usr/bin/env python3
"""Validate Activities cache OCSF sample (no Django required)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLE_PATH = Path(__file__).resolve().parent / "samples" / "sample_activities_cache_ocsf.json"


def validate_via_pydantic(data: dict) -> bool:
    class_uid = data.get("class_uid")
    try:
        if class_uid == 1007:
            from ocsf.v1_7_0.events import ProcessActivity

            ProcessActivity.model_validate(data)
        elif class_uid == 1001:
            from ocsf.v1_7_0.events import FileActivity

            FileActivity.model_validate(data)
        else:
            print(f"Unsupported class_uid {class_uid}", file=sys.stderr)
            return False
        print("✓ Validation passed (pydantic-ocsf)")
        return True
    except ImportError:
        print("pydantic-ocsf not installed; structural check only", file=sys.stderr)
        required = {"class_uid", "type_uid", "activity_id", "time", "unmapped", "metadata"}
        missing = required - set(data)
        if missing:
            print(f"Missing keys: {missing}", file=sys.stderr)
            return False
        print("✓ Structural check passed")
        return True
    except Exception as exc:
        print(f"✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate Activities cache OCSF sample")
    parser.add_argument("--no-api", action="store_true", help="Use pydantic-ocsf / structural check")
    args = parser.parse_args()
    data = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))
    if not args.no_api:
        print("Use --no-api (schema.ocsf.io not required for this validator).")
    ok = validate_via_pydantic(data)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
