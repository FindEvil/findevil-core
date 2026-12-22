#!/usr/bin/env python3
"""Fetch public ShimCache SYSTEM hive samples into a gitignored cache.

Verifies SHA-256. Nothing here is customer evidence.

Usage:
  python backend/processor/parsers/shimcache/scripts/fetch_samples.py
  python backend/processor/parsers/shimcache/scripts/fetch_samples.py --cache-dir /tmp/shimcache-cache
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = PACKAGE / "testdata" / "manifest.json"
DEFAULT_CACHE = PACKAGE / "testdata" / "cache"


def _fetch(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=180) as resp:
            return resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"network transport error: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)

    if not args.manifest.is_file():
        print(f"error: manifest not found at {args.manifest}", file=sys.stderr)
        return 1

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    samples = doc.get("samples") or []
    if not samples:
        print("error: manifest has no samples", file=sys.stderr)
        return 1

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    ok = 0
    for sample in samples:
        sample_id = sample["id"]
        url = sample["url"]
        expected = sample["sha256"].lower()
        dest = args.cache_dir / sample_id
        if dest.is_file():
            digest = hashlib.sha256(dest.read_bytes()).hexdigest()
            if digest == expected:
                print(f"ok (cached) {sample_id}")
                ok += 1
                continue
            print(
                f"error: SHA-256 mismatch for cached {sample_id}\n"
                f"  expected {expected}\n"
                f"  got      {digest}",
                file=sys.stderr,
            )
            return 1

        print(f"fetch {sample_id}")
        try:
            data = _fetch(url)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            print(
                f"error: SHA-256 mismatch for {sample_id}\n"
                f"  expected {expected}\n"
                f"  got      {digest}",
                file=sys.stderr,
            )
            return 1
        dest.write_bytes(data)
        ok += 1
        print(f"ok {sample_id} ({len(data)} bytes)")

    print(f"fetched/verified {ok}/{len(samples)} samples into {args.cache_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
