#!/usr/bin/env python3
"""Prove dfir-ntfs can read $MFT and walk folders from a seekable stream (#508).

Opens the public msuhanov NTFS sample (or the synthetic image) as an in-memory
``BytesIO`` — not a path — and:

1. Locates ``/$MFT`` via ``FileSystemParser`` + ``MasterFileTableParser``
2. Extracts raw ``$MFT`` bytes (``FILE`` signature)
3. Walks directory indexes (``$I30`` IndexAllocation) for nested paths

Exit 0 on success. Expects samples already fetched into the cache.

Usage:
  python scripts/disk-images/fetch_samples.py
  python scripts/disk-images/prove_ntfs_reader.py
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
DEFAULT_CACHE = REPO_ROOT / ".cache" / "disk-images"


def _require_dfir_ntfs():
    try:
        from dfir_ntfs import Attributes, MFT
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise SystemExit(
            "error: dfir_ntfs is required (dfir-ntfs==1.1.20 from requirements.txt)"
        ) from exc
    return Attributes, MFT


def _walk_i30(MFT, Attributes, volume, volume_offset: int) -> list[str]:
    """Directory-index walk (fallback shape for when $MFT extract fails later)."""
    fs = MFT.FileSystemParser(volume, volume_offset)
    mft = MFT.MasterFileTableParser(fs)
    walked: list[str] = []
    for file_record in mft.file_records():
        try:
            file_paths = mft.build_full_paths(file_record, True)
        except MFT.MasterFileTableException:
            continue
        if not file_paths:
            continue
        parent_path = file_paths[0][0]
        if parent_path == "/.":
            parent_path = ""

        for attribute in file_record.attributes(True):
            if type(attribute) is MFT.AttributeRecordResident:
                continue
            if (
                attribute.name == "$I30"
                and attribute.type_code == Attributes.ATTR_TYPE_INDEX_ALLOCATION
            ):
                i30 = attribute.value_decoded(volume, volume_offset, fs.cluster_size)
                for index_buffer in i30.index_buffers():
                    for index_entry in index_buffer.index_entries():
                        attr_file_name_raw = index_entry.get_attribute()
                        if attr_file_name_raw is None or len(attr_file_name_raw) <= 66:
                            continue
                        attr_file_name = Attributes.FileName(attr_file_name_raw)
                        walked.append(f"{parent_path}/{attr_file_name.get_file_name()}")
    return walked


def prove_public_sample(cache: Path, sample: dict) -> None:
    Attributes, MFT = _require_dfir_ntfs()
    raw_path = cache / sample["id"] / "ntfs-lastaccess.raw"
    if not raw_path.is_file():
        raise SystemExit(
            f"error: missing {raw_path}; run scripts/disk-images/fetch_samples.py first"
        )
    volume_offset = int(sample["volume_offset_bytes"])
    data = raw_path.read_bytes()
    bio = io.BytesIO(data)

    fs = MFT.FileSystemParser(bio, volume_offset)
    mft = MFT.MasterFileTableParser(fs)
    mft_record = mft.get_file_record_by_path("/$MFT")
    if mft_record is None or not mft_record.is_in_use():
        raise SystemExit("error: /$MFT not found or not in use on public sample stream")

    bio.seek(0)
    fs_extract = MFT.FileSystemParser(bio, volume_offset)
    mft_bytes = fs_extract.read(fs_extract.file_size)
    if not mft_bytes.startswith(b"FILE"):
        raise SystemExit("error: extracted $MFT does not start with FILE signature")

    paths: list[str] = []
    bio.seek(0)
    fs_paths = MFT.FileSystemParser(bio, volume_offset)
    mft_paths = MFT.MasterFileTableParser(fs_paths)
    for file_record in mft_paths.file_records():
        try:
            paths.extend(mft_paths.build_full_paths(file_record))
        except MFT.MasterFileTableException:
            continue
    if "/test/1.txt" not in paths:
        raise SystemExit(f"error: expected /test/1.txt in MFT paths; got {paths[:20]!r}…")

    bio.seek(0)
    walked = _walk_i30(MFT, Attributes, bio, volume_offset)
    if not any(p.endswith("/test") or p.endswith("/1.txt") for p in walked):
        raise SystemExit(
            f"error: directory walk did not find /test or /1.txt; sample={walked[:30]!r}"
        )

    print("PASS public sample via BytesIO stream:")
    print(f"  volume_offset={volume_offset}")
    print(f"  $MFT extracted_bytes={len(mft_bytes)} signature={mft_bytes[:4]!r}")
    print(f"  mft_path_count={len(paths)} includes=/test/1.txt")
    print(f"  i30_walk_count={len(walked)} includes_test_tree=yes")


def prove_synthetic(cache: Path, synthetic: dict) -> None:
    Attributes, MFT = _require_dfir_ntfs()
    raw_path = cache / synthetic["id"] / "synthetic.raw"
    if not raw_path.is_file():
        print(f"SKIP synthetic proof (missing {raw_path})")
        return
    volume_offset = int(synthetic.get("volume_offset_bytes") or 0)
    bio = io.BytesIO(raw_path.read_bytes())
    fs = MFT.FileSystemParser(bio, volume_offset)
    mft = MFT.MasterFileTableParser(fs)
    if mft.get_file_record_by_path("/$MFT") is None:
        raise SystemExit("error: synthetic /$MFT missing")
    bio.seek(0)
    walked = _walk_i30(MFT, Attributes, bio, volume_offset)
    if not any("hello.txt" in p for p in walked):
        raise SystemExit(f"error: synthetic I30 walk missing hello.txt; got {walked!r}")
    print("PASS synthetic sample via BytesIO stream:")
    print(f"  i30_walk includes=/hello.txt (count={len(walked)})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    prove_public_sample(args.cache_dir, doc["samples"][0])
    prove_synthetic(args.cache_dir, doc.get("synthetic") or {})
    print("NTFS reader choice: dfir-ntfs 1.1.20 (already pinned); pyfsntfs not required.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
