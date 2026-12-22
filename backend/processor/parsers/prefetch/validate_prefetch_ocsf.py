#!/usr/bin/env python3
"""
Standalone script to validate Prefetch OCSF output against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_prefetch_ocsf.py
    python validate_prefetch_ocsf.py --live
    python validate_prefetch_ocsf.py --no-api
    python validate_prefetch_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# Sample Prefetch OCSF record (Process Activity Launch, activity_id 1) - OCSF 1.7.0 compliant
SAMPLE_PREFETCH_OCSF = {
    "class_uid": 1007,
    "type_uid": 100701,
    "activity_id": 1,
    "category_uid": 1,
    "severity_id": 1,
    "time": 1704192686000,
    "process": {
        "name": "NOTEPAD.EXE",
    },
    "device": {
        "name": "unknown",
        "type_id": 0,
    },
    "unmapped": {
        "prefetch_hash": "ABCD1234",
        "run_count": "5",
        "version": "Windows 10/Windows 11",
        "loaded_dll_count": 10,
        "loaded_dlls": ["C:\\Windows\\System32\\kernel32.dll"],
        "file_metrics_count": 20,
        "file_metrics": [{"filename": "C:\\Windows\\notepad.exe", "file_reference": "N/A", "flags": "N/A"}],
        "total_block_count": "N/A",
        "directories": {"count": 3, "paths": ["C:\\Windows\\System32"]},
        "source_file": "/path/to/NOTEPAD.EXE-ABCD1234.pf",
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil Prefetch Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}


def get_live_record(prefetch_dir: Path, pf_path: Path) -> dict:
    """Run prefetch.py --ocsf and return first JSON line as dict."""
    prefetch_script = prefetch_dir / "prefetch.py"
    if not prefetch_script.exists():
        sys.stderr.write(f"Error: prefetch.py not found at {prefetch_script}\n")
        sys.exit(1)
    if not pf_path.exists():
        sys.stderr.write(f"Error: Test file not found at {pf_path}\n")
        sys.exit(1)
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(prefetch_script),
                "--ocsf",
                "-f",
                str(pf_path.resolve()),
                "-o",
                tmp_path,
            ],
            capture_output=True,
            text=True,
            cwd=str(prefetch_dir),
        )
        if result.returncode != 0:
            sys.stderr.write(f"prefetch.py failed: {result.stderr}\n")
            sys.exit(1)
        with open(tmp_path, "r", encoding="utf-8") as f:
            lines = [line for line in f.read().strip().split("\n") if line.strip()]
        if not lines:
            sys.stderr.write("No OCSF output from prefetch.py\n")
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
        from ocsf.v1_7_0.events import ProcessActivity

        event = ProcessActivity.model_validate(data)
        print("\n✓ Validation passed (pydantic-ocsf ProcessActivity model)")
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError:
        print(
            "pydantic-ocsf not installed. Run: pip install pydantic-ocsf",
            file=sys.stderr,
        )
        print(
            "Or use the API: python validate_prefetch_ocsf.py --api-url <URL>",
            file=sys.stderr,
        )
        return False
    except Exception as e:
        print(f"\n✗ Validation failed: {e}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Prefetch OCSF format against OCSF schema (no Django required)"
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
        help="Validate live output from prefetch.py --ocsf on a test .pf file",
    )
    parser.add_argument(
        "--file",
        type=str,
        default=None,
        help="Path to prefetch .pf file (for --live); default: script_dir/test.pf",
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        pf_path = Path(args.file).resolve() if args.file else script_dir / "test.pf"
        data = get_live_record(script_dir, pf_path)
    else:
        data = SAMPLE_PREFETCH_OCSF

    print("Validating Prefetch OCSF record:")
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
