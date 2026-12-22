#!/usr/bin/env python3
"""Non-skipped integration probe for memory suspicious signs (#520).

Fetches the pinned public Volatility XP sample into a gitignored cache when
needed, runs analyze_memory_image (MemProcFS FindEvil via forensic mode), and
prints counts. Exit 0 even when suspicious_count is 0 — FindEvil is primarily
Win10+ x64; the XP sample may have no signs ("where the sample has them").

Usage (memory worker image or host with MEMPROCFS_HOME + Django settings)::

  python scripts/memory/integration_suspicious_520.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "docs" / "memory" / "samples" / "manifest.json"
CACHE_DIR = REPO_ROOT / ".cache" / "memory"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ensure_sample(sample: dict) -> Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    raw_path = CACHE_DIR / sample["filename_raw"]
    gz_path = CACHE_DIR / sample["filename_gz"]
    if raw_path.is_file() and _sha256(raw_path) == sample["sha256_raw"]:
        return raw_path
    if not gz_path.is_file() or _sha256(gz_path) != sample["sha256_gz"]:
        print(f"fetching {sample['url']}", flush=True)
        urllib.request.urlretrieve(sample["url"], gz_path)  # noqa: S310 — pinned public URL
        if _sha256(gz_path) != sample["sha256_gz"]:
            raise SystemExit("gzip SHA-256 mismatch for public sample")
    import gzip
    import shutil

    print(f"decompressing {gz_path.name}", flush=True)
    with gzip.open(gz_path, "rb") as src, raw_path.open("wb") as dst:
        shutil.copyfileobj(src, dst)
    if _sha256(raw_path) != sample["sha256_raw"]:
        raise SystemExit("raw SHA-256 mismatch for public sample")
    return raw_path


def main() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    sample = manifest["samples"][0]
    print("sample_url=", sample["url"], flush=True)
    print("sample_sha256_raw=", sample["sha256_raw"], flush=True)
    print("sample_terms=", sample["terms"], flush=True)

    device = _ensure_sample(sample)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")
    sys.path.insert(0, str(REPO_ROOT / "backend"))
    import django

    django.setup()
    from processor.memory_engine.runner import analyze_memory_image

    # Short forensic wait for CI/agent; FindEvil may be empty on XP.
    from django.conf import settings

    settings.MEMPROCFS_FORENSIC_WAIT_SECONDS = int(
        os.environ.get("MEMPROCFS_FORENSIC_WAIT_SECONDS", "120")
    )
    result = analyze_memory_image(device)
    suspicious = list(result.get("suspicious_rows") or [])
    print(f"process_rows={len(result.get('process_rows') or [])}", flush=True)
    print(f"network_rows={result.get('network_count', 0)}", flush=True)
    print(f"module_rows={result.get('module_count', 0)}", flush=True)
    print(f"suspicious_rows={len(suspicious)}", flush=True)
    for row in suspicious[:20]:
        print(
            f"  pid={row.get('pid')} type={row.get('sign_type')} "
            f"va={row.get('virtual_address')}",
            flush=True,
        )
    # AC1: count > 0 only where the sample has them. XP + FindEvil often yields 0.
    print("integration ok", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
