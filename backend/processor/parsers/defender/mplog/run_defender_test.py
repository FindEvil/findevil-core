#!/usr/bin/env python3
"""
Run the Defender MP log parser on defender_test files and print OCSF output.
No Elasticsearch required. Run from backend: python processor/parsers/defender/mplog/run_defender_test.py
"""
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add backend to path
_backend = Path(__file__).resolve().parent.parent.parent.parent.parent
if str(_backend) not in sys.path:
    sys.path.insert(0, str(_backend))

from processor.parsers.defender.mplog.mplog import MPLogParser, _flat_to_ocsf

DEFENDER_TEST_DIR = Path(__file__).resolve().parent / "defender_test"


def main():
    if not DEFENDER_TEST_DIR.is_dir():
        print(f"Defender test dir not found: {DEFENDER_TEST_DIR}", file=sys.stderr)
        sys.exit(1)

    parser = MPLogParser()
    files = sorted(DEFENDER_TEST_DIR.glob("*.log"))
    if not files:
        print("No .log files in defender_test", file=sys.stderr)
        sys.exit(1)

    print(f"Parsing {len(files)} file(s) from {DEFENDER_TEST_DIR}\n")

    for input_path in files:
        print(f"=== {input_path.name} ===")
        content = parser._read_file_content(input_path)
        print(f"  Lines read: {len(content)}")

        is_mplog = input_path.name.startswith("MPLog-")
        is_mpdetection = input_path.name.startswith("MPDetection-")
        previous_lines = []
        count = 0
        first_ocsf = None
        first_ocsf_keys = None

        for line in content:
            record = None
            if is_mplog:
                record = parser.parse_line(line.strip(), previous_lines)
                if record:
                    record["log_type"] = "mplog"
                    record["artifact_type"] = "mplog"
            elif is_mpdetection:
                record = parser.parse_detection_line(line.strip())
                if record:
                    record["log_type"] = "detection"
                    record["artifact_type"] = "mplog"

            if record:
                count += 1
                ocsf_record = _flat_to_ocsf(record, record["log_type"])
                if first_ocsf is None:
                    first_ocsf = ocsf_record
                    first_ocsf_keys = list(ocsf_record.keys())
                previous_lines = []

        print(f"  Records parsed: {count}")
        if first_ocsf is not None:
            print(f"  First OCSF keys ({len(first_ocsf_keys)}): {sorted(first_ocsf_keys)}")
            required_2004 = {"class_uid", "type_uid", "time", "finding_info", "device", "metadata"}
            required_1007 = {"class_uid", "type_uid", "time", "process", "device", "metadata"}
            cu = first_ocsf.get("class_uid")
            if cu == 2004:
                missing = required_2004 - set(first_ocsf_keys)
            elif cu == 1007:
                missing = required_1007 - set(first_ocsf_keys)
            else:
                missing = set()
            if missing:
                print(f"  MISSING REQUIRED OCSF FIELDS: {missing}")
            else:
                print(f"  All required OCSF fields present.")
            # Print first record as JSON (truncate unmapped if huge)
            out = dict(first_ocsf)
            if "unmapped" in out and isinstance(out["unmapped"], dict):
                out["unmapped"] = {"...": f"{len(out['unmapped'])} keys"}
            print(f"  First record (sample):\n{json.dumps(out, indent=2, default=str)[:1200]}...")
        else:
            print("  No records produced.")
        print()

    print("Done.")


def run_full_parse():
    """Run full parse() with media path and mocked ES; print what would be indexed."""
    if not DEFENDER_TEST_DIR.is_dir():
        print(f"Defender test dir not found: {DEFENDER_TEST_DIR}", file=sys.stderr)
        sys.exit(1)

    # Build path that contains 'media' so parse() can extract case_name/system_name
    # e.g. .../media/testcase/defender_test/MPDetection-xxx.log
    media_parent = DEFENDER_TEST_DIR.parent
    if "media" not in str(media_parent):
        # Create a path under backend: backend/media/testcase/defender_test
        media_root = _backend / "media" / "testcase" / "defender_test"
        media_root.mkdir(parents=True, exist_ok=True)
        input_path = media_root / "MPDetection-20241210-185743.log"
        if not input_path.exists():
            import shutil
            src = DEFENDER_TEST_DIR / "MPDetection-20241210-185743.log"
            if src.exists():
                shutil.copy(src, input_path)
            else:
                print("No MPDetection file to copy", file=sys.stderr)
                sys.exit(1)
    else:
        input_path = next(DEFENDER_TEST_DIR.glob("MPDetection*.log"), None)
        if not input_path:
            input_path = next(DEFENDER_TEST_DIR.glob("*.log"), None)
        if not input_path:
            print("No log file found", file=sys.stderr)
            sys.exit(1)

    print("=== Full parse() with mocked ES ===\n")
    print(f"Input: {input_path}")
    print(f"Path has 'media': {'media' in input_path.parts}\n")

    captured_actions = []

    def fake_bulk(es, actions, **kwargs):
        nonlocal captured_actions
        captured_actions = list(actions)
        return len(actions), 0

    with patch.object(MPLogParser, "create_index_if_not_exists", MagicMock()), patch.object(
        MPLogParser, "create_aliases", MagicMock()
    ), patch("processor.parsers.base_parser.helpers.bulk", fake_bulk):
        parser = MPLogParser()
        result = parser.parse(input_path, input_path.parent)

    print(f"Parse success: {result.success}")
    print(f"Parsed data: {result.parsed_data}\n")
    if captured_actions:
        first = captured_actions[0]
        src = first.get("_source", {})
        keys = sorted(src.keys())
        print(f"First indexed _source keys ({len(keys)}): {keys}")
        required = {"class_uid", "type_uid", "time", "finding_info", "device", "metadata"}
        missing = required - set(keys)
        if missing:
            print(f"MISSING in indexed doc: {missing}")
        else:
            print("All required OCSF fields present in indexed doc.")
    else:
        print("No actions captured (bulk not called or no records).")


if __name__ == "__main__":
    if "--full" in sys.argv:
        run_full_parse()
    else:
        main()
