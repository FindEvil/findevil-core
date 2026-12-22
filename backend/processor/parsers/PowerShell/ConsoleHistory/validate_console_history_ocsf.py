#!/usr/bin/env python3
"""
Standalone script to validate Console History (PowerShell) OCSF output against the OCSF schema.
No Django required. Run from anywhere.

Usage:
    python validate_console_history_ocsf.py
    python validate_console_history_ocsf.py --live
    python validate_console_history_ocsf.py --no-api
    python validate_console_history_ocsf.py --api-url https://schema.ocsf.io/api/v2/validate
"""

import argparse
import json
import sys
from pathlib import Path

# Sample Console History OCSF record (Process Activity Launch, activity_id 1) - OCSF 1.7.0 compliant
SAMPLE_CONSOLE_HISTORY_OCSF = {
    "class_uid": 1007,
    "type_uid": 100701,
    "activity_id": 1,
    "category_uid": 1,
    "severity_id": 1,
    "time": 1704192686000,
    "process": {
        "name": "powershell.exe",
        "command_line": "Get-Process",
    },
    "device": {
        "name": "unknown",
        "type_id": 0,
    },
    "actor": {
        "user": {"name": "TestUser"},
    },
    "unmapped": {
        "source_file": "case1/system1/Users/TestUser/AppData/Roaming/Microsoft/Windows/PowerShell/ConsoleHost_history.txt",
        "file_path": "case1/system1/Users/TestUser/AppData/Roaming/Microsoft/Windows/PowerShell/ConsoleHost_history.txt",
        "file_name": "ConsoleHost_history.txt",
        "file_extension": "txt",
        "artifact_type": "console_history",
        "command_index": 1,
        "is_last_command": True,
    },
    "metadata": {
        "version": "1.7.0",
        "product": {"name": "FindEvil Console History Parser", "version": "1.0"},
        "profiles": ["host"],
    },
}


def get_live_record(script_dir: Path) -> dict:
    """Build an OCSF record using the real parser's record_to_ocsf and parse_line."""
    # Ensure backend is on path so processor.parsers... and base_parser resolve
    backend_dir = script_dir.parent.parent.parent.parent  # ConsoleHistory -> PowerShell -> parsers -> processor -> backend
    if str(backend_dir) not in sys.path:
        sys.path.insert(0, str(backend_dir))
    from processor.parsers.PowerShell.ConsoleHistory.console_history import (
        record_to_ocsf,
        ConsoleHistoryParser,
    )

    parser_instance = ConsoleHistoryParser()
    parsed = parser_instance.parse_line("Get-Process")
    if not parsed:
        sys.stderr.write("parse_line('Get-Process') returned None\n")
        sys.exit(1)
    command_line = parsed["process"]["command_line"]
    return record_to_ocsf(
        command_line=command_line,
        time_ms=1704192686000,
        username="TestUser",
        source_file="case1/system1/Users/TestUser/AppData/Roaming/Microsoft/Windows/PowerShell/ConsoleHost_history.txt",
        file_name="ConsoleHost_history.txt",
        file_extension="txt",
        command_index=1,
        is_last_command=True,
    )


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
            "Or use the API: python validate_console_history_ocsf.py --api-url <URL>",
            file=sys.stderr,
        )
        return False
    except Exception as e:
        print(f"\n✗ Validation failed: {e}", file=sys.stderr)
        return False


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate Console History OCSF format against OCSF schema (no Django required)"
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
        help="Validate live-shaped record built with parser's record_to_ocsf and parse_line",
    )
    args = parser.parse_args()

    script_dir = Path(__file__).resolve().parent
    if args.live:
        data = get_live_record(script_dir)
    else:
        data = SAMPLE_CONSOLE_HISTORY_OCSF

    print("Validating Console History OCSF record:")
    print(json.dumps(data, indent=2)[:800] + ("..." if len(json.dumps(data)) > 800 else ""))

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
