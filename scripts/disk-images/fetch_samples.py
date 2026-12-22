#!/usr/bin/env python3
"""Fetch public NTFS samples and derive disk-image formats for the #508 spike.

Public source files only. Writes into a gitignored cache (default
``.cache/disk-images/``). Records SHA-256 for every produced file in
``hashes.json`` inside that cache. Never commit binary images.

Requires on PATH for derivation / synthetic build:
  - ewfacquire (ewf-tools)
  - qemu-img (qemu-utils)
  - mkntfs, ntfscp (ntfs-3g)

Usage:
  python scripts/disk-images/fetch_samples.py
  python scripts/disk-images/fetch_samples.py --cache-dir /tmp/disk-images-cache
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
DEFAULT_CACHE = REPO_ROOT / ".cache" / "disk-images"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "fe-disk-images-spike/508"}
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        return resp.read()


def _require_tools() -> None:
    missing = [
        name
        for name in ("ewfacquire", "qemu-img", "mkntfs", "ntfscp")
        if shutil.which(name) is None
    ]
    if missing:
        raise SystemExit(
            "error: missing tools on PATH: "
            + ", ".join(missing)
            + " (install ewf-tools, qemu-utils, ntfs-3g)"
        )


def _run(cmd: list[str], *, cwd: Path | None = None) -> None:
    subprocess.run(cmd, check=True, cwd=cwd)


def _record(hashes: dict[str, str], rel: str, path: Path) -> None:
    hashes[rel] = _sha256_file(path)


def fetch_digital_corpora_e01(sample: dict, cache: Path, hashes: dict[str, str]) -> Path:
    """Fetch a Digital Corpora E01 into ``digital-corpora/`` (for #539 metadata tests)."""
    out_dir = cache / "digital-corpora"
    out_dir.mkdir(parents=True, exist_ok=True)
    filename = sample["filename"]
    path = out_dir / filename
    expected = sample["sha256"].lower()
    if path.is_file() and _sha256_file(path) == expected:
        print(f"ok (cached) digital-corpora/{filename}")
        _record(hashes, f"digital-corpora/{filename}", path)
        return path
    print(f"fetch digital-corpora/{filename}")
    data = _fetch(sample["url"])
    digest = _sha256_bytes(data)
    if digest != expected:
        raise SystemExit(
            f"error: SHA-256 mismatch for {filename}\n"
            f"  expected {expected}\n"
            f"  got      {digest}"
        )
    path.write_bytes(data)
    print(f"ok digital-corpora/{filename} ({len(data)} bytes)")
    _record(hashes, f"digital-corpora/{filename}", path)
    return path


def fetch_public_sample(sample: dict, cache: Path, hashes: dict[str, str]) -> Path:
    sample_id = sample["id"]
    out_dir = cache / sample_id
    out_dir.mkdir(parents=True, exist_ok=True)
    gz_path = out_dir / "ntfs-lastaccess.raw.gz"
    raw_path = out_dir / "ntfs-lastaccess.raw"

    expected_gz = sample["sha256_gz"].lower()
    expected_raw = sample["sha256_raw"].lower()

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

    if raw_path.is_file() and _sha256_file(raw_path) == expected_raw:
        print(f"ok (cached) {sample_id} raw")
    else:
        raw = gzip.decompress(gz_path.read_bytes())
        digest = _sha256_bytes(raw)
        if digest != expected_raw:
            raise SystemExit(
                f"error: SHA-256 mismatch for {sample_id} raw\n"
                f"  expected {expected_raw}\n"
                f"  got      {digest}"
            )
        raw_path.write_bytes(raw)
        print(f"ok {sample_id} raw ({len(raw)} bytes)")

    _record(hashes, f"{sample_id}/ntfs-lastaccess.raw.gz", gz_path)
    _record(hashes, f"{sample_id}/ntfs-lastaccess.raw", raw_path)
    return raw_path


def derive_formats(
    raw_path: Path, out_dir: Path, hashes: dict[str, str], prefix: str
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    vhd = out_dir / f"{prefix}.vhd"
    vhdx = out_dir / f"{prefix}.vhdx"
    vmdk = out_dir / f"{prefix}.vmdk"
    print(f"derive qemu-img formats from {raw_path.name}")
    _run(["qemu-img", "convert", "-f", "raw", "-O", "vpc", str(raw_path), str(vhd)])
    _run(["qemu-img", "convert", "-f", "raw", "-O", "vhdx", str(raw_path), str(vhdx)])
    _run(["qemu-img", "convert", "-f", "raw", "-O", "vmdk", str(raw_path), str(vmdk)])
    _record(hashes, f"{out_dir.name}/{vhd.name}", vhd)
    _record(hashes, f"{out_dir.name}/{vhdx.name}", vhdx)
    _record(hashes, f"{out_dir.name}/{vmdk.name}", vmdk)

    e01_stem = out_dir / prefix
    # Remove prior E01 segments so ewfacquire does not refuse to overwrite.
    for old in out_dir.glob(f"{prefix}.E0*"):
        old.unlink()
    print(f"derive E01 via ewfacquire from {raw_path.name}")
    _run(
        [
            "ewfacquire",
            "-u",
            "-q",
            "-t",
            str(e01_stem),
            "-c",
            "none",
            "-f",
            "encase6",
            "-C",
            "contoso-spike",
            "-D",
            "public-sample-derived",
            "-e",
            "fe-spike",
            "-E",
            "508",
            "-N",
            "synthetic-placeholders-only",
            "-m",
            "fixed",
            "-M",
            "logical",
            str(raw_path),
        ]
    )
    e01 = out_dir / f"{prefix}.E01"
    if not e01.is_file():
        raise SystemExit(f"error: expected {e01} after ewfacquire")
    _record(hashes, f"{out_dir.name}/{e01.name}", e01)

    # Split raw into two equal-ish parts (deterministic from the source bytes).
    raw_size = raw_path.stat().st_size
    part_size = (raw_size + 1) // 2
    split_0 = out_dir / f"{prefix}.split.00.raw"
    split_1 = out_dir / f"{prefix}.split.01.raw"
    print(f"derive split raw ({part_size} + remainder)")
    with raw_path.open("rb") as src:
        split_0.write_bytes(src.read(part_size))
        split_1.write_bytes(src.read())
    _record(hashes, f"{out_dir.name}/{split_0.name}", split_0)
    _record(hashes, f"{out_dir.name}/{split_1.name}", split_1)


def derive_multi_e01(
    raw_path: Path, out_dir: Path, hashes: dict[str, str], prefix: str
) -> None:
    """Derive a multi-segment E01 (small segment size) for missing-piece tests."""
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = out_dir / prefix
    for old in out_dir.glob(f"{prefix}.E0*"):
        old.unlink()
    print(f"derive multi-segment E01 via ewfacquire from {raw_path.name}")
    _run(
        [
            "ewfacquire",
            "-u",
            "-q",
            "-t",
            str(stem),
            "-c",
            "none",
            "-f",
            "encase6",
            "-C",
            "contoso-spike",
            "-D",
            "public-sample-derived",
            "-e",
            "fe-spike",
            "-E",
            "509",
            "-N",
            "synthetic-placeholders-only",
            "-m",
            "fixed",
            "-M",
            "logical",
            "-S",
            "2097152",
            str(raw_path),
        ]
    )
    segments = sorted(out_dir.glob(f"{prefix}.E0*"))
    if len(segments) < 2:
        raise SystemExit(
            f"error: expected multi-segment E01 for {prefix}, found {len(segments)}"
        )
    for segment in segments:
        _record(hashes, f"{out_dir.name}/{segment.name}", segment)


def derive_split_vmdk(
    raw_path: Path, out_dir: Path, hashes: dict[str, str], prefix: str
) -> None:
    """Derive a two-file VMDK (descriptor + extent) for extent-list tests."""
    out_dir.mkdir(parents=True, exist_ok=True)
    descriptor = out_dir / f"{prefix}.vmdk"
    for old in out_dir.glob(f"{prefix}*.vmdk"):
        old.unlink()
    print(f"derive split VMDK via qemu-img from {raw_path.name}")
    _run(
        [
            "qemu-img",
            "convert",
            "-f",
            "raw",
            "-O",
            "vmdk",
            "-o",
            "subformat=twoGbMaxExtentSparse",
            str(raw_path),
            str(descriptor),
        ]
    )
    if not descriptor.is_file():
        raise SystemExit(f"error: expected {descriptor} after qemu-img")
    _record(hashes, f"{out_dir.name}/{descriptor.name}", descriptor)
    for extent in sorted(out_dir.glob(f"{prefix}-s*.vmdk")):
        _record(hashes, f"{out_dir.name}/{extent.name}", extent)


def build_synthetic(cache: Path, synthetic: dict, hashes: dict[str, str]) -> Path:
    out_dir = cache / synthetic["id"]
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "synthetic.raw"
    size = int(synthetic["size_bytes"])
    label = synthetic.get("label") or "CONTOSO"

    print(f"build synthetic NTFS ({size} bytes) with mkntfs/ntfscp (no mount)")
    # Sparse-ish zero file; mkntfs -F formats a regular file without mounting.
    with raw_path.open("wb") as fh:
        fh.truncate(size)
    _run(["mkntfs", "-F", "-Q", "-L", label, "-c", "4096", str(raw_path)])

    hello = out_dir / "hello.txt"
    hello.write_text("hello from contoso WS-01\n", encoding="utf-8")
    _run(["ntfscp", "-f", str(raw_path), str(hello), "hello.txt"])
    _record(hashes, f"{out_dir.name}/synthetic.raw", raw_path)
    return raw_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    parser.add_argument(
        "--skip-derive",
        action="store_true",
        help="Only fetch/decompress the public sample (no qemu/ewf/ntfs tools).",
    )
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
    hashes: dict[str, str] = {}

    public_raw = fetch_public_sample(samples[0], args.cache_dir, hashes)

    for corpora in doc.get("digital_corpora_e01") or []:
        fetch_digital_corpora_e01(corpora, args.cache_dir, hashes)

    if not args.skip_derive:
        _require_tools()
        derived_dir = args.cache_dir / "derived-from-public"
        derive_formats(public_raw, derived_dir, hashes, prefix="public")
        synthetic_raw = build_synthetic(args.cache_dir, doc["synthetic"], hashes)
        synthetic_derived = args.cache_dir / "derived-from-synthetic"
        derive_formats(synthetic_raw, synthetic_derived, hashes, prefix="synthetic")
        # Extra fixtures for #509 reader tests (multi-E01 + descriptor-based split VMDK).
        derive_multi_e01(synthetic_raw, synthetic_derived, hashes, prefix="multi")
        derive_split_vmdk(synthetic_raw, synthetic_derived, hashes, prefix="split")

    hashes_path = args.cache_dir / "hashes.json"
    hashes_path.write_text(
        json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"recorded {len(hashes)} hashes -> {hashes_path}")
    print(
        "note: qemu-img and ewfacquire embed timestamps, so derived-format "
        "hashes are run-local; only the public source gz/raw hashes are pinned "
        "in the committed manifest."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
