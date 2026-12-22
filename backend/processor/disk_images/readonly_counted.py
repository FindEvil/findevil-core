"""Read-only stream wrapper with a shared cross-segment byte budget (#539)."""

from __future__ import annotations

import io
from typing import BinaryIO, Optional

# Spec v2 / #539: metadata reads are capped at 64 MiB across all segments/extents.
METADATA_READ_CAP_BYTES = 64 * 1024 * 1024


class ReadCapExceeded(Exception):
    """Byte budget for one evidence-item metadata read was exceeded."""

    reason_code = "read_cap_exceeded"


class ByteBudget:
    """Shared counter for bytes read across every segment/extent of one item."""

    def __init__(self, limit: int = METADATA_READ_CAP_BYTES) -> None:
        if limit < 0:
            raise ValueError("limit must be non-negative")
        self.limit = int(limit)
        self.used = 0

    def record(self, nbytes: int) -> None:
        if nbytes <= 0:
            return
        self.used += int(nbytes)
        if self.used > self.limit:
            raise ReadCapExceeded()


class ReadOnlyCountedIO(io.RawIOBase):
    """Read-only, seekable wrapper that counts ``read`` bytes against a budget.

    Writes and truncates raise so evidence stays immutable. Used as the
    file-object passed into libyal ``open_file_objects`` APIs.
    """

    def __init__(self, raw: BinaryIO, budget: ByteBudget) -> None:
        super().__init__()
        self._raw = raw
        self._budget = budget
        self._closed = False

    @property
    def budget(self) -> ByteBudget:
        return self._budget

    def readable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return True

    @property
    def closed(self) -> bool:  # type: ignore[override]
        return self._closed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._raw.close()
        except OSError:
            pass

    def tell(self) -> int:
        self._ensure_open()
        return int(self._raw.tell())

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._ensure_open()
        return int(self._raw.seek(offset, whence))

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        self._ensure_open()
        data = self._raw.read(size)
        if data:
            self._budget.record(len(data))
        return data or b""

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        data = self.read(len(buffer))
        n = len(data)
        buffer[:n] = data
        return n

    def write(self, b) -> int:  # type: ignore[no-untyped-def, override]
        raise io.UnsupportedOperation("metadata file objects are read-only")

    def truncate(self, size: Optional[int] = None) -> int:  # type: ignore[override]
        raise io.UnsupportedOperation("metadata file objects are read-only")

    def fileno(self) -> int:
        self._ensure_open()
        return int(self._raw.fileno())

    def _ensure_open(self) -> None:
        if self._closed:
            raise ValueError("I/O operation on closed counted stream")
