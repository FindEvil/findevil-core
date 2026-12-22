"""Bulk request size. Small demo mode keeps each request inside a 1 GB heap."""

from __future__ import annotations

from processor.fe_env import fe_env, fe_small

# 10 MB per bulk chunk avoids 100 MB request spikes on single-node 2 GB ES heaps.
_NORMAL_MAX_CHUNK_BYTES = 10 * 1024 * 1024
_SMALL_MAX_CHUNK_BYTES = 8 * 1024 * 1024
_SMALL_CHUNK_DOCS = 200


def bulk_chunk_size(normal: int) -> int:
    if fe_small():
        return min(int(normal), _SMALL_CHUNK_DOCS)
    return int(normal)


def bulk_max_chunk_bytes() -> int:
    if fe_small():
        return _SMALL_MAX_CHUNK_BYTES
    override = fe_env("FE_BULK_MAX_CHUNK_BYTES").strip()
    if override.isdigit() and int(override) > 0:
        return int(override)
    return _NORMAL_MAX_CHUNK_BYTES
