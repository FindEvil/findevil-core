#!/usr/bin/env python3
"""Fetch the pinned public Windows memory sample for the #516 spike.

Writes into a gitignored cache (default ``.cache/memory/``). Never commit the
binary. Records SHA-256 in ``hashes.json`` inside that cache.

Usage:
  python scripts/memory/fetch_sample.py
  python scripts/memory/fetch_sample.py --cache-dir /tmp/memory-cache
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "memory" / "samples" / "manifest.json"
DEFAULT_CACHE = REPO_ROOT / ".cache" / "memory"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "fe-memory-spike/516"}
    )
    with urllib.request.urlopen(req, timeout=600) as resp:
        return resp.read()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to samples manifest JSON",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=DEFAULT_CACHE,
        help="Gitignored cache directory",
    )
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    samples = manifest.get("samples") or []
    if not samples:
        print("error: no samples in manifest", file=sys.stderr)
        return 1

    sample = samples[0]
    cache: Path = args.cache_dir
    out_dir = cache / sample["id"]
    out_dir.mkdir(parents=True, exist_ok=True)

    gz_name = sample["filename_gz"]
    raw_name = sample["filename_raw"]
    gz_path = out_dir / gz_name
    raw_path = out_dir / raw_name

    hashes: dict[str, str] = {}
    hashes_path = cache / "hashes.json"
    if hashes_path.is_file():
        hashes = json.loads(hashes_path.read_text(encoding="utf-8"))

    need_fetch = True
    if gz_path.is_file() and _sha256_file(gz_path) == sample["sha256_gz"]:
        need_fetch = False
        print(f"cache hit: {gz_path}")

    if need_fetch:
        print(f"fetching {sample['url']}")
        data = _fetch(sample["url"])
        digest = hashlib.sha256(data).hexdigest()
        if digest != sample["sha256_gz"]:
            print(
                f"error: sha256 mismatch for gz: got {digest}, "
                f"expected {sample['sha256_gz']}",
                file=sys.stderr,
            )
            return 1
        gz_path.write_bytes(data)
        print(f"wrote {gz_path} ({len(data)} bytes)")

    if (not raw_path.is_file()) or _sha256_file(raw_path) != sample["sha256_raw"]:
        print(f"decompressing {gz_path}")
        with gzip.open(gz_path, "rb") as src, raw_path.open("wb") as dst:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)
        raw_digest = _sha256_file(raw_path)
        if raw_digest != sample["sha256_raw"]:
            print(
                f"error: sha256 mismatch for raw: got {raw_digest}, "
                f"expected {sample['sha256_raw']}",
                file=sys.stderr,
            )
            return 1
        print(f"wrote {raw_path}")
    else:
        print(f"cache hit: {raw_path}")

    rel_gz = f"{sample['id']}/{gz_name}"
    rel_raw = f"{sample['id']}/{raw_name}"
    hashes[rel_gz] = sample["sha256_gz"]
    hashes[rel_raw] = sample["sha256_raw"]
    hashes_path.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n")
    print(f"recorded hashes in {hashes_path}")
    print("terms:", sample.get("terms", "")[:200], "...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
