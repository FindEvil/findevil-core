#!/usr/bin/env python3
"""
Standalone script to validate LNK OCSF output against the OCSF schema.
No Django required.

Usage:
    python validate_lnk_ocsf.py
    python validate_lnk_ocsf.py --no-api
    python validate_lnk_ocsf.py --live --file /path/to/file.lnk
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SAMPLE_LNK_OCSF = {
    "class_uid": 1001,
    "type_uid": 100114,
    "activity_id": 14,
    "category_uid": 1,
    "severity_id": 1,
    "time": 1704192686000,
    "device": {"name": "unknown", "type_id": 0},
    "file": {
        "name": "budget.xlsx",
        "path": "C:/Users/alice/Documents/budget.xlsx",
        "type_id": 1,
        "size": 24576,
        "ext": "xlsx",
    },
    "unmapped": {
        "link_flags_raw": 1,
        "link_flags": {"has_id_list": True, "is_unicode": True},
        "shell_item_segments": [],
        "source_path": "C:/Users/alice/Desktop/budget.lnk",
        "mft_reference": "12345-2",
        "mft_entry": 12345,
        "mft_sequence": 2,
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil LNK Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}


def get_live_record(lnk_dir: Path, lnk_path: Path) -> dict:
    script = lnk_dir / "lnk.py"
    if not script.exists():
        sys.stderr.write(f"Error: lnk.py not found at {script}\n")
        sys.exit(1)
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                str(lnk_path.resolve()),
                "-o",
                "jsonl",
                "--out-file",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            cwd=str(lnk_dir),
        )
        if result.returncode != 0:
            sys.stderr.write(f"lnk.py failed: {result.stderr}\n")
            sys.exit(1)
        with open(tmp_path, encoding="utf-8") as f:
            lines = [ln for ln in f.read().splitlines() if ln.strip()]
        if not lines:
            sys.stderr.write("No OCSF output from lnk.py\n")
            sys.exit(1)
        return json.loads(lines[0])
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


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
            print("\nAPI validation response:")
            print(json.dumps(result, indent=2))
            return True
    except Exception as exc:
        print(f"API validation failed: {exc}", file=sys.stderr)
        return False


def validate_structural(data: dict) -> bool:
    """Lightweight offline check when pydantic-ocsf is unavailable."""
    required = {
        "class_uid": 1001,
        "type_uid": 100114,
        "activity_id": 14,
        "category_uid": 1,
        "severity_id": 1,
    }
    for key, expected in required.items():
        if data.get(key) != expected:
            print(f"\n✗ Structural check failed: {key}={data.get(key)!r} expected {expected}", file=sys.stderr)
            return False
    if "unmapped" not in data or "metadata" not in data or "time" not in data:
        print("\n✗ Structural check failed: missing unmapped/metadata/time", file=sys.stderr)
        return False
    print("\n✓ Validation passed (structural File System Activity Open checks)")
    print(f"  class_uid: {data['class_uid']}, type_uid: {data['type_uid']}")
    return True


def validate_via_pydantic(data: dict) -> bool:
    try:
        from ocsf.v1_7_0.events import FileActivity

        event = FileActivity.model_validate(data)
        print("\n✓ Validation passed (pydantic-ocsf FileActivity model)")
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError:
        print(
            "pydantic-ocsf not installed; falling back to structural checks.",
            file=sys.stderr,
        )
        return validate_structural(data)
    except Exception as exc:
        print(f"\n✗ Validation failed: {exc}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate LNK OCSF format against OCSF schema"
    )
    parser.add_argument(
        "--api-url",
        type=str,
        default="https://schema.ocsf.io/api/v2/validate",
    )
    parser.add_argument("--no-api", action="store_true")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--file", type=str, default=None)
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        if not args.file:
            sys.stderr.write("--live requires --file path to a .lnk\n")
            sys.exit(1)
        data = get_live_record(script_dir, Path(args.file))
    else:
        sample_path = script_dir / "samples" / "sample_lnk_ocsf.json"
        if sample_path.exists():
            data = json.loads(sample_path.read_text(encoding="utf-8"))
            # Strip ES envelope for core OCSF validation
            data = {
                k: v
                for k, v in data.items()
                if k not in ("@timestamp", "type", "case_name", "system_name")
            }
        else:
            data = SAMPLE_LNK_OCSF

    print("Validating LNK OCSF record:")
    print(json.dumps(data, indent=2)[:600] + "...")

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
