#!/usr/bin/env python3
"""
Standalone script to validate USN Journal OCSF output against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_usnjrnl_ocsf.py
    python validate_usnjrnl_ocsf.py --live
    python validate_usnjrnl_ocsf.py --no-api
    python validate_usnjrnl_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Sample USN Journal OCSF record (File System Activity Create, activity_id 1) - OCSF 1.7.0 compliant
SAMPLE_USNJRNL_OCSF = {
    "class_uid": 1001,
    "type_uid": 100101,
    "activity_id": 1,
    "category_uid": 1,
    "severity_id": 1,
    "time": 1704192686000,
    "file": {
        "name": "example.txt",
        "path": "example.txt",
        "type_id": 1,
    },
    "device": {
        "name": "unknown",
        "type_id": 0,
    },
    "unmapped": {
        "reason": "FILE_CREATE",
        "fileAttributes": "ARCHIVE",
        "usn": 12345678,
        "mftEntryNumber": 100,
        "mftSeqNumber": 1,
        "reference_number": "100-1",
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil USN Journal Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}


def get_live_record(usnjrnl_dir: Path, journal_path: Path) -> dict:
    """Run usnjrnl.py --ocsf and return first JSON line as dict."""
    usnjrnl_script = usnjrnl_dir / "usnjrnl.py"
    if not usnjrnl_script.exists():
        sys.stderr.write(f"Error: usnjrnl.py not found at {usnjrnl_script}\n")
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
                str(usnjrnl_script),
                "--ocsf",
                "-f",
                str(journal_path.resolve()),
                "-o",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            cwd=str(usnjrnl_dir),
        )
        if result.returncode != 0:
            sys.stderr.write(f"usnjrnl.py failed: {result.stderr}\n")
            sys.exit(1)
        with open(tmp_path, "r", encoding="utf-8") as f:
            lines = [line for line in f.read().strip().split("\n") if line.strip()]
        if not lines:
            sys.stderr.write("No OCSF output from usnjrnl.py\n")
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
    except Exception as e:
        print(f"API validation failed: {e}", file=sys.stderr)
        print(
            "Tip: Use --no-api for pydantic-ocsf (no network), or set --api-url.",
            file=sys.stderr,
        )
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
            "pydantic-ocsf not installed. Run: pip install pydantic-ocsf",
            file=sys.stderr,
        )
        print(
            "Or use the API: python validate_usnjrnl_ocsf.py --api-url <URL>",
            file=sys.stderr,
        )
        return False
    except Exception as e:
        print(f"\n✗ Validation failed: {e}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate USN Journal OCSF format against OCSF schema (no Django required)"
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
        help="Validate live output from usnjrnl.py --ocsf on a test journal file",
    )
    parser.add_argument(
        "--file",
        type=str,
        default=None,
        help="Path to USN journal file (for --live); default: script_dir/test_usnjrnl.bin",
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        journal_path = Path(args.file).resolve() if args.file else script_dir / "test_usnjrnl.bin"
        data = get_live_record(script_dir, journal_path)
    else:
        data = SAMPLE_USNJRNL_OCSF

    print("Validating USN Journal OCSF record:")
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
