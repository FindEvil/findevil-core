#!/usr/bin/env python3
"""
Standalone script to validate Amcache OCSF samples against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_amcache_ocsf.py
    python validate_amcache_ocsf.py --no-api
    python validate_amcache_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def load_samples(script_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    samples_dir = script_dir / "samples"
    paths = [
        samples_dir / "sample_amcache_file_ocsf.json",
        samples_dir / "sample_amcache_program_ocsf.json",
    ]
    out: list[tuple[str, dict[str, Any]]] = []
    for path in paths:
        if not path.is_file():
            sys.stderr.write(f"Missing sample: {path}\n")
            sys.exit(1)
        data = json.loads(path.read_text(encoding="utf-8"))
        out.append((path.name, data))
    return out


def core_ocsf(data: dict[str, Any]) -> dict[str, Any]:
    """Drop FindEvil uploader-only fields before schema validation."""
    skip = {
        "@timestamp",
        "type",
        "case_name",
        "system_name",
        "source_path",
        "hive_source",
        "recovered_from_logs",
    }
    return {k: v for k, v in data.items() if k not in skip}


def validate_via_api(api_url: str, data: dict[str, Any]) -> bool:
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
            print("\nAPI validation response:")
            print(json.dumps(result, indent=2)[:800])
            return True
    except Exception as exc:
        print(f"API validation failed: {exc}", file=sys.stderr)
        print(
            "Tip: Use --no-api for pydantic-ocsf (no network), or set --api-url.",
            file=sys.stderr,
        )
        return False


def validate_structural(data: dict[str, Any]) -> bool:
    """Offline fallback when pydantic-ocsf is not installed (same pattern as SRUM)."""
    class_uid = data.get("class_uid")
    if class_uid == 5007:
        required = (
            "category_uid",
            "severity_id",
            "time",
            "type_uid",
            "activity_id",
            "query_result_id",
            "file",
            "device",
            "metadata",
            "unmapped",
        )
        if data.get("activity_id") != 1 or data.get("type_uid") != 500701:
            print(
                "\n✗ Structural check failed: File Query expects activity_id=1 / type_uid=500701",
                file=sys.stderr,
            )
            return False
        if data.get("query_result_id") != 1:
            print(
                "\n✗ Structural check failed: query_result_id must be 1 (Exists)",
                file=sys.stderr,
            )
            return False
        file_obj = data.get("file")
        if not isinstance(file_obj, dict) or "type_id" not in file_obj:
            print(
                "\n✗ Structural check failed: file.type_id required",
                file=sys.stderr,
            )
            return False
        label = "File Query (5007)"
    elif class_uid == 5020:
        required = (
            "category_uid",
            "severity_id",
            "time",
            "type_uid",
            "activity_id",
            "package",
            "device",
            "metadata",
            "unmapped",
        )
        if data.get("activity_id") != 2 or data.get("type_uid") != 502002:
            print(
                "\n✗ Structural check failed: Software Inventory expects "
                "activity_id=2 / type_uid=502002",
                file=sys.stderr,
            )
            return False
        package = data.get("package")
        if not isinstance(package, dict) or "name" not in package:
            print(
                "\n✗ Structural check failed: package.name required",
                file=sys.stderr,
            )
            return False
        label = "Software Inventory Info (5020)"
    else:
        print(f"\n✗ Unsupported class_uid: {class_uid}", file=sys.stderr)
        return False

    for key in required:
        if key not in data:
            print(f"\n✗ Structural check failed: missing {key}", file=sys.stderr)
            return False

    unmapped = data.get("unmapped") or {}
    if not isinstance(unmapped, dict):
        print("\n✗ Structural check failed: unmapped must be an object", file=sys.stderr)
        return False
    for key in ("entry_kind", "format", "key_path"):
        if key not in unmapped:
            print(
                f"\n✗ Structural check failed: unmapped.{key} required",
                file=sys.stderr,
            )
            return False

    banned = ("first_run", "executed", "first_seen")
    blob = json.dumps(data)
    for name in banned:
        if f'"{name}"' in blob:
            print(
                f"\n✗ Structural check failed: forbidden field name {name!r}",
                file=sys.stderr,
            )
            return False

    print(f"\n✓ Structural check passed ({label})")
    print(f"  class_uid: {data['class_uid']}, type_uid: {data['type_uid']}")
    print(f"  unmapped.entry_kind: {unmapped.get('entry_kind')}")
    return True


def validate_via_pydantic(data: dict[str, Any]) -> bool:
    class_uid = data.get("class_uid")
    try:
        if class_uid == 5007:
            from ocsf.v1_7_0.events import FileQuery

            event = FileQuery.model_validate(data)
            label = "FileQuery"
        elif class_uid == 5020:
            from ocsf.v1_7_0.events import SoftwareInfo

            event = SoftwareInfo.model_validate(data)
            label = "SoftwareInfo"
        else:
            print(f"\n✗ Unsupported class_uid: {class_uid}", file=sys.stderr)
            return False
        print(f"\n✓ Validation passed (pydantic-ocsf {label})")
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError:
        print(
            "pydantic-ocsf not installed; falling back to structural check.",
            file=sys.stderr,
        )
        return validate_structural(data)
    except Exception as exc:
        print(f"\n✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Amcache OCSF samples against OCSF schema"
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
        help="Use pydantic-ocsf / structural check instead of API (no network)",
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    samples = load_samples(script_dir)
    all_ok = True
    for name, raw in samples:
        data = core_ocsf(raw)
        print(f"Validating {name}:")
        print(json.dumps(data, indent=2)[:500] + "...")
        if args.no_api:
            ok = validate_via_pydantic(data)
        else:
            ok = validate_via_api(args.api_url, data)
            if not ok:
                print("Falling back to pydantic-ocsf...")
                ok = validate_via_pydantic(data)
        all_ok = all_ok and ok

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
