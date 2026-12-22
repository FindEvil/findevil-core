"""Deterministic public-EVTX amplifier for testbed measurements (#556).

Builds about 48 MiB and about 200 MiB EVTX files from a public sample at run
time. Amplified bytes are never committed — write them under a caller-provided
cache directory (gitignored) or a temp path.

Algorithm (same chunk rule as ``experiments/rust-parsers/scripts/fetch-samples.sh``):

1. Keep the 4096-byte ``ElfFile`` header.
2. Keep only whole 64 KiB chunks after the header.
3. Tile those chunks, in order, until another chunk would pass ``target_size``.

Record identifiers inside a copied chunk are unchanged, so Elasticsearch
``_count`` can collapse on amplified Security logs. The output is deterministic:
the same source bytes and target size always yield the same file.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Final

EVTX_MAGIC: Final[bytes] = b"ElfFile\x00"
EVTX_HEADER_SIZE: Final[int] = 4096
EVTX_CHUNK_SIZE: Final[int] = 65536
# Header field ``header_block_size`` (uint16 at offset 40).
_HEADER_BLOCK_SIZE_OFFSET: Final[int] = 40

TARGET_48_MIB: Final[int] = 48 * 1024 * 1024
TARGET_200_MIB: Final[int] = 200 * 1024 * 1024


def amplify_evtx_bytes(source: bytes, target_size: int) -> bytes:
    """Return a deterministic amplified EVTX of at most ``target_size`` bytes.

    When ``target_size`` is smaller than ``source``, the source is returned
    unchanged. Otherwise the length is ``4096 + n * 65536`` and ``<= target_size``.
    """
    if target_size < 0:
        raise ValueError("target_size must be non-negative")
    if len(source) < EVTX_HEADER_SIZE:
        raise ValueError("source EVTX shorter than a file header")
    if source[:8] != EVTX_MAGIC:
        raise ValueError("source is not an EVTX file")
    header_block = struct.unpack_from("<H", source, _HEADER_BLOCK_SIZE_OFFSET)[0]
    if header_block != EVTX_HEADER_SIZE:
        raise ValueError("unexpected EVTX header block size")
    if target_size <= len(source):
        return bytes(source)

    body = source[EVTX_HEADER_SIZE:]
    full = (len(body) // EVTX_CHUNK_SIZE) * EVTX_CHUNK_SIZE
    if full < EVTX_CHUNK_SIZE:
        raise ValueError("source EVTX has no full 64 KiB chunk")
    chunks = body[:full]
    chunk_count = full // EVTX_CHUNK_SIZE

    out = bytearray(source[:EVTX_HEADER_SIZE])
    index = 0
    while len(out) + EVTX_CHUNK_SIZE <= target_size:
        start = (index % chunk_count) * EVTX_CHUNK_SIZE
        out.extend(chunks[start : start + EVTX_CHUNK_SIZE])
        index += 1
    return bytes(out)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def amplified_cache_path(cache_dir: Path, *, target_size: int, source_sha256: str) -> Path:
    """Stable cache filename (content-free: size + source digest only)."""
    short = source_sha256[:16]
    return cache_dir / f"public-evtx-amplified-{target_size}-from-{short}.evtx"


def ensure_amplified_evtx(
    *,
    source: bytes,
    target_size: int,
    cache_dir: Path,
) -> Path:
    """Build or reuse a cached amplified EVTX. Never commits the file."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    source_sha = sha256_bytes(source)
    dest = amplified_cache_path(cache_dir, target_size=target_size, source_sha256=source_sha)
    if dest.is_file() and dest.stat().st_size > 0:
        return dest
    payload = amplify_evtx_bytes(source, target_size)
    partial = dest.with_suffix(dest.suffix + ".partial")
    partial.write_bytes(payload)
    partial.replace(dest)
    return dest
