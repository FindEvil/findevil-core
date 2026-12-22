#!/usr/bin/env python3
"""Validate NTFS $LogFile OCSF output. No Django required.

Usage:
    python validate_logfile_ocsf.py
    python validate_logfile_ocsf.py --no-api
    python validate_logfile_ocsf.py --live --file /path/to/LogFile
    python validate_logfile_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[3]
SPEC_SCHEMA = REPO_ROOT / "spec" / "spec-schema-windows-logfile-record.schema.json"
SAMPLE_PATH = SCRIPT_DIR / "samples" / "sample_logfile_ocsf.json"


def load_sample() -> dict:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def get_live_record(logfile_dir: Path, journal_path: Path) -> dict:
    script = logfile_dir / "logfile.py"
    if not script.exists():
        sys.stderr.write(f"Error: logfile.py not found at {script}\n")
        sys.exit(1)
    if not journal_path.exists():
        sys.stderr.write(f"Error: Test file not found at {journal_path}\n")
        sys.exit(1)
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "--ocsf",
                "-f",
                str(journal_path.resolve()),
                "-o",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            cwd=str(logfile_dir),
        )
        if result.returncode != 0:
            sys.stderr.write(f"logfile.py failed: {result.stderr}\n")
            sys.exit(1)
        with open(tmp_path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line.strip()]
        if not lines:
            sys.stderr.write("No OCSF output from logfile.py\n")
            sys.exit(1)
        return json.loads(lines[0])
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def validate_via_jsonschema(data: dict) -> bool:
    try:
        import jsonschema
    except ImportError:
        print("jsonschema not installed.", file=sys.stderr)
        return False
    if not SPEC_SCHEMA.exists():
        print(f"Spec schema not found: {SPEC_SCHEMA}", file=sys.stderr)
        return False
    schema = json.loads(SPEC_SCHEMA.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(instance=data, schema=schema)
        print("\n✓ Validation passed (spec-schema-windows-logfile-record.schema.json)")
        return True
    except Exception as exc:
        print(f"\n✗ JSON Schema validation failed: {exc}", file=sys.stderr)
        return False


def validate_via_pydantic(data: dict) -> bool:
    try:
        from ocsf.v1_7_0.events import FileActivity

        event = FileActivity.model_validate(data)
        print("\n✓ Validation passed (pydantic-ocsf FileActivity model)")
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError:
        print(
            "pydantic-ocsf not installed (optional). JSON Schema check is sufficient.",
            file=sys.stderr,
        )
        return False
    except Exception as exc:
        print(f"\n✗ pydantic-ocsf validation failed: {exc}", file=sys.stderr)
        return False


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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate NTFS $LogFile OCSF records (no Django required)"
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
        help="Offline validation via JSON Schema (and pydantic-ocsf if installed)",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Validate live output from logfile.py --ocsf",
    )
    parser.add_argument(
        "--file",
        type=str,
        default=None,
        help="Path to $LogFile (for --live)",
    )
    args = parser.parse_args()

    if args.live:
        if not args.file:
            sys.stderr.write("--live requires --file path to a $LogFile\n")
            sys.exit(1)
        data = get_live_record(SCRIPT_DIR, Path(args.file).resolve())
    else:
        data = load_sample()

    print("Validating NTFS $LogFile OCSF record:")
    print(json.dumps(data, indent=2)[:600] + "...")

    schema_ok = validate_via_jsonschema(data)
    if args.no_api:
        validate_via_pydantic(data)
        sys.exit(0 if schema_ok else 1)

    api_ok = validate_via_api(args.api_url, data)
    if not api_ok:
        print("Falling back to offline JSON Schema...")
        schema_ok = validate_via_jsonschema(data)
    sys.exit(0 if (api_ok or schema_ok) else 1)


if __name__ == "__main__":
    main()
