#!/usr/bin/env python3
"""Fetch public Veeam VBK samples for #506 / dissect.archive spike and tests.

Writes into a gitignored cache (default ``.cache/veeam-backups/``). Verifies
pinned SHA-256 values from ``docs/veeam-backups/samples/manifest.json``.

Usage:
  python scripts/veeam-backups/fetch_samples.py
  python scripts/veeam-backups/fetch_samples.py --cache-dir /tmp/veeam-cache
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
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "veeam-backups" / "samples" / "manifest.json"
DEFAULT_CACHE = REPO_ROOT / ".cache" / "veeam-backups"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "fe-veeam-samples/506"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        return resp.read()


def fetch_sample(sample: dict, cache_dir: Path) -> Path:
    sample_id = sample["id"]
    out_dir = cache_dir / sample_id
    out_dir.mkdir(parents=True, exist_ok=True)
    gz_path = out_dir / f"{sample_id}.vbk.gz"
    vbk_path = out_dir / f"{sample_id}.vbk"

    expected_gz = sample["sha256_gz"].lower()
    expected_vbk = sample["sha256_vbk"].lower()

    if gz_path.is_file() and _sha256_file(gz_path) == expected_gz:
        print(f"ok (cached) {sample_id} gz")
    else:
        print(f"fetch {sample_id}")
        data = _fetch(sample["url"])
        digest = _sha256_bytes(data)
        if digest != expected_gz:
            raise SystemExit(
                f"error: SHA-256 mismatch for {sample_id} gz\n"
                f"  expected {expected_gz}\n"
                f"  got      {digest}"
            )
        gz_path.write_bytes(data)
        print(f"ok {sample_id} gz ({len(data)} bytes)")

    if vbk_path.is_file() and _sha256_file(vbk_path) == expected_vbk:
        print(f"ok (cached) {sample_id} vbk")
        return vbk_path

    with gzip.open(gz_path, "rb") as gz_fh:
        raw = gz_fh.read()
    digest = _sha256_bytes(raw)
    if digest != expected_vbk:
        raise SystemExit(
            f"error: SHA-256 mismatch for {sample_id} vbk\n"
            f"  expected {expected_vbk}\n"
            f"  got      {digest}"
        )
    vbk_path.write_bytes(raw)
    print(f"ok {sample_id} vbk ({len(raw)} bytes)")
    return vbk_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    samples = manifest.get("samples") or []
    if not samples:
        raise SystemExit("error: manifest has no samples")

    args.cache_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    for sample in samples:
        paths.append(fetch_sample(sample, args.cache_dir))

    index = {
        "manifest": str(args.manifest.relative_to(REPO_ROOT)),
        "samples": [
            {
                "id": s["id"],
                "vbk_path": str((args.cache_dir / s["id"] / f"{s['id']}.vbk").resolve()),
            }
            for s in samples
        ],
    }
    index_path = args.cache_dir / "index.json"
    index_path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"fetched/verified {len(paths)}/{len(samples)} samples into {args.cache_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())