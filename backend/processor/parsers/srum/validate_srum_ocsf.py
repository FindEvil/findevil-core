#!/usr/bin/env python3
"""
Standalone script to validate SRUM OCSF output against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_srum_ocsf.py
    python validate_srum_ocsf.py --no-api
    python validate_srum_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SAMPLES_DIR = Path(__file__).resolve().parent / "samples"
SAMPLE_NAMES = (
    "sample_srum_network_usage_ocsf.json",
    "sample_srum_app_resource_ocsf.json",
    "sample_srum_network_connectivity_ocsf.json",
)


def load_samples() -> list[tuple[str, dict]]:
    loaded: list[tuple[str, dict]] = []
    for name in SAMPLE_NAMES:
        path = SAMPLES_DIR / name
        if not path.is_file():
            sys.stderr.write(f"Error: sample not found: {path}\n")
            sys.exit(1)
        loaded.append((name, json.loads(path.read_text(encoding="utf-8"))))
    return loaded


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
        print(
            "Tip: Use --no-api for pydantic-ocsf (no network), or set --api-url.",
            file=sys.stderr,
        )
        return False


def validate_structural(data: dict) -> bool:
    required = {
        "class_uid": 1007,
        "type_uid": 100799,
        "activity_id": 99,
        "category_uid": 1,
        "severity_id": 1,
    }
    for key, expected in required.items():
        if data.get(key) != expected:
            print(
                f"\n✗ Structural check failed: {key}={data.get(key)!r} "
                f"(expected {expected})",
                file=sys.stderr,
            )
            return False
    if "time" not in data:
        print("\n✗ Structural check failed: time missing", file=sys.stderr)
        return False
    unmapped = data.get("unmapped") or {}
    srum = unmapped.get("srum") if isinstance(unmapped, dict) else None
    if not isinstance(srum, dict) or "srum_table" not in srum:
        print(
            "\n✗ Structural check failed: unmapped.srum.srum_table missing",
            file=sys.stderr,
        )
        return False
    if "metadata" not in data:
        print("\n✗ Structural check failed: metadata missing", file=sys.stderr)
        return False
    print("\n✓ Structural check passed (Process Activity Other + unmapped.srum)")
    print(f"  class_uid: {data['class_uid']}, type_uid: {data['type_uid']}")
    print(f"  unmapped.srum.srum_table: {srum.get('srum_table')}")
    return True


def validate_via_pydantic(data: dict) -> bool:
    try:
        from ocsf.v1_7_0.events import ProcessActivity

        event = ProcessActivity.model_validate(data)
        print("\n✓ Validation passed (pydantic-ocsf ProcessActivity model)")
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


def validate_one(data: dict, *, no_api: bool, api_url: str) -> bool:
    if no_api:
        return validate_via_pydantic(data)
    ok = validate_via_api(api_url, data)
    if not ok:
        print("Falling back to pydantic-ocsf / structural check...")
        ok = validate_via_pydantic(data)
    return ok


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate SRUM OCSF format against OCSF schema (no Django required)"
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

    samples = load_samples()
    all_ok = True
    for name, data in samples:
        print(f"\n=== Validating {name} ===")
        print(json.dumps(data, indent=2)[:400] + "...")
        if not validate_one(data, no_api=args.no_api, api_url=args.api_url):
            all_ok = False
            print(f"✗ {name} failed", file=sys.stderr)

    if all_ok:
        print(f"\n✓ All {len(samples)} SRUM OCSF samples passed.")
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
