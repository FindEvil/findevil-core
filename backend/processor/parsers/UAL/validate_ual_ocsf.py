#!/usr/bin/env python3
"""
Standalone script to validate UAL OCSF output against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_ual_ocsf.py
    python validate_ual_ocsf.py --live
    python validate_ual_ocsf.py --no-api
    python validate_ual_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

# Synthetic UAL OCSF record (RDP Activity, class_uid 4005). Accounts are
# contoso\\alice (this event) and contoso\\bob. Host is WS-01.
# 2024-06-01 12:00:00 UTC.
SAMPLE_UAL_OCSF = {
    "class_uid": 4005,
    "type_uid": 400599,
    "activity_id": 99,
    "category_uid": 4,
    "severity_id": 1,
    "time": 1717243200000,
    "actor": {"user": {"name": "contoso\\alice"}},
    "src_endpoint": {"ip": "203.0.113.10"},
    "device": {"name": "WS-01", "type_id": 0},
    "count": 1,
    "unmapped": {
        "role_guid": "{11111111-2222-3333-4444-555555555555}",
        "role_description": "Remote Desktop Services",
        "insert_date": "2024-06-01 12:00:00.000000",
        "last_access": "2024-06-01 12:00:00.000000",
        "tenant_id": "{00000000-0000-0000-0000-000000000000}",
        "source_file": "synthetic_ual.json",
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil UAL Parser", "version": "1.0"},
        "profiles": ["host"],
    },
    "start_time": 1717243200000,
}


def get_live_record(ual_dir: Path, mdb_path: Path) -> dict:
    """Run ual.py --ocsf and return first JSON line as dict."""
    ual_script = ual_dir / "ual.py"
    if not ual_script.exists():
        sys.stderr.write(f"Error: ual.py not found at {ual_script}\n")
        sys.exit(1)
    if not mdb_path.exists():
        sys.stderr.write(f"Error: Test file not found: {mdb_path}\n")
        sys.exit(1)
    result = subprocess.run(
        [sys.executable, str(ual_script), "--ocsf", "-o", str(mdb_path.resolve())],
        capture_output=True,
        text=True,
        cwd=str(ual_dir),
    )
    if result.returncode != 0:
        sys.stderr.write(f"ual.py failed: {result.stderr}\n")
        sys.exit(1)
    lines = [line for line in result.stdout.strip().split("\n") if line.strip()]
    if not lines:
        sys.stderr.write("No OCSF output from ual.py\n")
        sys.exit(1)
    return json.loads(lines[0])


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
        from ocsf.v1_7_0.events import RdpActivity

        event = RdpActivity.model_validate(data)
        print("\n✓ Validation passed (pydantic-ocsf RdpActivity model)")
        print(f"  class_uid: {event.class_uid}, type_uid: {event.type_uid}")
        return True
    except ImportError:
        print(
            "pydantic-ocsf not installed. Run: pip install pydantic-ocsf",
            file=sys.stderr,
        )
        print(
            "Or use the API: python validate_ual_ocsf.py --api-url <URL>",
            file=sys.stderr,
        )
        return False
    except Exception as e:
        print(f"\n✗ Validation failed: {e}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate UAL OCSF format against OCSF schema (no Django required)"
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
        help=(
            "Validate ual.py --ocsf output when test_ual.mdb is present. "
            "If that file is absent, skip the parse and validate the synthetic sample."
        ),
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        mdb_path = script_dir / "test_ual.mdb"
        if mdb_path.exists():
            data = get_live_record(script_dir, mdb_path)
        else:
            print(
                "No local UAL database (test_ual.mdb). "
                "Skipping the live parse and validating the synthetic sample "
                "(contoso\\alice, contoso\\bob, host WS-01)."
            )
            data = SAMPLE_UAL_OCSF
    else:
        data = SAMPLE_UAL_OCSF

    print("Validating UAL OCSF record:")
    print(json.dumps(data, indent=2)[:500] + "...")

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
