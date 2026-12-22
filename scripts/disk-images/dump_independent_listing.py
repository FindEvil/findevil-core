#!/usr/bin/env python3
"""Dump an independent file listing of a public NTFS sample (#511).

Uses dfir-ntfs ``MasterFileTableParser.build_full_paths`` directly — not
Find Evil Core's listing builder. The Sleuth Kit / pytsk3 / dfVFS are not used.

Writes JSON to stdout (or ``--output``). The committed fixture is
``docs/disk-images/samples/expected-listing-msuhanov-ntfs-lastaccess.json``.

Usage:
  python scripts/disk-images/fetch_samples.py --skip-derive
  python scripts/disk-images/dump_independent_listing.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
DEFAULT_CACHE = REPO_ROOT / ".cache" / "disk-images"
DEFAULT_OUTPUT = (
    REPO_ROOT
    / "docs"
    / "disk-images"
    / "samples"
    / "expected-listing-msuhanov-ntfs-lastaccess.json"
)


def _require_dfir_ntfs():
    try:
        from dfir_ntfs import MFT
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise SystemExit(
            "error: dfir_ntfs is required (dfir-ntfs==1.1.20 from requirements.txt)"
        ) from exc
    return MFT


def dump_listing(raw_path: Path, volume_offset: int) -> dict:
    MFT = _require_dfir_ntfs()
    with raw_path.open("rb") as fh:
        fs = MFT.FileSystemParser(fh, volume_offset)
        parser = MFT.MasterFileTableParser(fs)
        entries: list[dict] = []
        for file_record in parser.file_records():
            try:
                paths = parser.build_full_paths(file_record)
            except MFT.MasterFileTableException:
                continue
            if not paths:
                continue
            path = str(paths[0])
            is_folder = bool(file_record.get_flags() & MFT.FILE_FILE_NAME_INDEX_PRESENT)
            entries.append(
                {
                    "entry_number": int(file_record.get_master_file_table_number()),
                    "sequence": int(file_record.get_sequence_number()),
                    "full_path": path,
                    "name": path.rstrip("/").rsplit("/", 1)[-1] if path else "",
                    "type": "folder" if is_folder else "file",
                    "is_deleted": not bool(file_record.is_in_use()),
                }
            )
    entries.sort(key=lambda e: (e["entry_number"], e["sequence"]))
    return {
        "description": (
            "Independent listing of the public msuhanov ntfs-lastaccess sample. "
            "Produced with dfir-ntfs MasterFileTableParser.build_full_paths "
            "(this script). The Sleuth Kit / pytsk3 / dfVFS were not used. "
            "Directory-walk fallback omits unnamed unused FRS and deleted "
            "entries that are no longer in $I30."
        ),
        "sample_id": "msuhanov-ntfs-lastaccess",
        "volume_offset_bytes": volume_offset,
        "entries": entries,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print JSON to stdout instead of writing --output.",
    )
    args = parser.parse_args(argv)

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    sample = doc["samples"][0]
    raw_path = args.cache_dir / sample["id"] / "ntfs-lastaccess.raw"
    if not raw_path.is_file():
        print(
            f"error: missing {raw_path}; run scripts/disk-images/fetch_samples.py first",
            file=sys.stderr,
        )
        return 1
    listing = dump_listing(raw_path, int(sample["volume_offset_bytes"]))
    text = json.dumps(listing, indent=2) + "\n"
    if args.stdout:
        sys.stdout.write(text)
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"wrote {len(listing['entries'])} entries -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
