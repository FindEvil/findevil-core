"""Deterministic public-$MFT amplifier for testbed / design measurements (#339 T4).

Builds ~50 MiB and ~200 MiB ``$MFT`` images from a public sample at run time.
Amplified bytes are never committed — write them under a caller-provided cache
directory (gitignored) or a temp path.

Algorithm (content-free, deterministic):

1. Detect the FILE record stride from the first record's allocated size
   (same rule as ``fe-mft``).
2. Keep the full source image as the prefix.
3. Append tiled copies of every full source record, rewriting the NTFS 3.1+
   record-number field (FILE header offset 0x2C) to the new slot index so
   entry numbers stay unique. Stop on a record boundary at or under the
   target size.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile
from pathlib import Path
from typing import Final

# Public e2e fixture (same zip the dual-MFT CI smoke uses).
PUBLIC_E2E_ZIP_REL: Final[str] = "frontend/findevilanalyzer/e2e/fixtures/public-evtx-mft.zip"
PUBLIC_E2E_MFT_MEMBER: Final[str] = "WS-PARSER/$MFT"

TARGET_50_MIB: Final[int] = 50 * 1024 * 1024
TARGET_200_MIB: Final[int] = 200 * 1024 * 1024

_ENTRY_DEFAULT = 1024
_RECORD_NUMBER_OFFSET = 44


def detect_stride(data: bytes) -> int:
    """Return MFT record stride in bytes (power-of-two allocated size when valid)."""
    if len(data) < 32:
        return _ENTRY_DEFAULT
    if data[0:4] not in (b"FILE", b"BAAD"):
        return _ENTRY_DEFAULT
    allocated = struct.unpack_from("<I", data, 28)[0]
    if allocated < 512 or allocated > 65536 or (allocated & (allocated - 1)) != 0:
        return _ENTRY_DEFAULT
    if len(data) < allocated + 4:
        return allocated if allocated <= len(data) else _ENTRY_DEFAULT
    nxt = data[allocated : allocated + 4]
    if nxt in (b"FILE", b"BAAD", b"\x00\x00\x00\x00"):
        return allocated
    return _ENTRY_DEFAULT


def amplify_mft_bytes(source: bytes, target_size: int) -> bytes:
    """Return a deterministic amplified ``$MFT`` of about ``target_size`` bytes.

    Output length is ``<= target_size`` and a multiple of the record stride
    (unless ``target_size < len(source)``, in which case the source is returned
    unchanged). Same ``source`` + ``target_size`` always yields identical bytes.
    """
    if target_size < 0:
        raise ValueError("target_size must be non-negative")
    if not source:
        raise ValueError("source $MFT is empty")
    if target_size <= len(source):
        return bytes(source)

    stride = detect_stride(source)
    if stride <= 0:
        raise ValueError("invalid MFT stride")
    usable = (len(source) // stride) * stride
    if usable < stride:
        raise ValueError("source $MFT shorter than one record")
    body = source[:usable]

    out = bytearray(body)
    next_index = usable // stride
    body_count = usable // stride

    while len(out) + stride <= target_size:
        slot = next_index % body_count
        off = slot * stride
        rec = bytearray(body[off : off + stride])
        if rec[0:4] in (b"FILE", b"BAAD") and len(rec) >= _RECORD_NUMBER_OFFSET + 4:
            struct.pack_into("<I", rec, _RECORD_NUMBER_OFFSET, next_index & 0xFFFFFFFF)
        out.extend(rec)
        next_index += 1

    return bytes(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_public_e2e_mft(repo_root: Path) -> bytes:
    """Load ``WS-PARSER/$MFT`` from the checked-in public e2e zip."""
    zip_path = repo_root / PUBLIC_E2E_ZIP_REL
    if not zip_path.is_file():
        raise FileNotFoundError(f"public e2e zip missing: {zip_path}")
    with zipfile.ZipFile(zip_path) as zf:
        return zf.read(PUBLIC_E2E_MFT_MEMBER)


def amplified_cache_path(cache_dir: Path, *, target_size: int, source_sha256: str) -> Path:
    """Stable cache filename (content-free: size + source digest only)."""
    short = source_sha256[:16]
    return cache_dir / f"public-mft-amplified-{target_size}-from-{short}.mft"


def ensure_amplified_mft(
    *,
    source: bytes,
    target_size: int,
    cache_dir: Path,
) -> Path:
    """Build or reuse a cached amplified ``$MFT``. Never commits the file."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    source_sha = sha256_bytes(source)
    dest = amplified_cache_path(cache_dir, target_size=target_size, source_sha256=source_sha)
    data = amplify_mft_bytes(source, target_size)
    expected_sha = sha256_bytes(data)
    if dest.is_file() and dest.stat().st_size == len(data):
        # Reject truncated/corrupt cache hits (size alone is not enough).
        if sha256_bytes(dest.read_bytes()) == expected_sha:
            return dest
    tmp = dest.with_suffix(dest.suffix + ".partial")
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


def ensure_public_amplified_targets(
    repo_root: Path,
    cache_dir: Path,
    *,
    targets: tuple[int, ...] = (TARGET_50_MIB, TARGET_200_MIB),
) -> dict[int, Path]:
    """Amplify the public e2e ``$MFT`` to each target size under ``cache_dir``."""
    source = load_public_e2e_mft(repo_root)
    return {
        size: ensure_amplified_mft(source=source, target_size=size, cache_dir=cache_dir)
        for size in targets
    }
