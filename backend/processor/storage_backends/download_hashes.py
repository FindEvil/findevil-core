"""Streaming MD5 and SHA-256 while writing a downloaded object to disk (#538)."""

from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import BinaryIO

# Dual MD5+SHA-256 on the ingest hot path is CPU-heavy; overlap write + digest work when
# Pilot ARM measurement shows >10% slowdown (see docs/disk-images/ingest-download-hash-benchmark.md).
_HASH_EXECUTOR = ThreadPoolExecutor(max_workers=3, thread_name_prefix="ingest-download-hash")


@dataclass(frozen=True)
class StreamingDownloadHashes:
    size_bytes: int
    md5_hex: str
    sha256_hex: str


class HashingWriteThrough(BinaryIO):
    """File-like sink that hashes every byte written and persists to ``dest_path``."""

    def __init__(self, dest_path: str) -> None:
        self._file = open(dest_path, "wb")
        self._md5 = hashlib.md5()
        self._sha256 = hashlib.sha256()
        self.size_bytes = 0

    def write(self, b: bytes) -> int:  # type: ignore[override]
        if not b:
            return 0
        nbytes = len(b)
        self.size_bytes += nbytes
        file_handle = self._file
        md5 = self._md5
        sha256 = self._sha256
        fut_write = _HASH_EXECUTOR.submit(file_handle.write, b)
        fut_md5 = _HASH_EXECUTOR.submit(md5.update, b)
        fut_sha = _HASH_EXECUTOR.submit(sha256.update, b)
        written = fut_write.result()
        fut_md5.result()
        fut_sha.result()
        return int(written if written is not None else nbytes)

    def flush(self) -> None:
        self._file.flush()

    def close(self) -> None:
        self._file.close()

    def digests(self) -> StreamingDownloadHashes:
        return StreamingDownloadHashes(
            size_bytes=self.size_bytes,
            md5_hex=self._md5.hexdigest(),
            sha256_hex=self._sha256.hexdigest(),
        )
