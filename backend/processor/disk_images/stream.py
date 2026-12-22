"""Read-only seekable wrapper over libyal / raw media streams."""

from __future__ import annotations

import io
from typing import Any, BinaryIO, Callable, Optional


class DiskImageStream(io.RawIOBase):
    """Read-only, seekable view of reconstructed disk-image media bytes.

    Wraps a libyal handle or concatenated raw pieces. Writes are rejected so
    evidence stays immutable (Spec v3.1).
    """

    def __init__(
        self,
        impl: Any,
        *,
        media_size: int,
        format_name: str,
        closer: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        if media_size < 0:
            raise ValueError("media_size must be non-negative")
        self._impl = impl
        self._media_size = int(media_size)
        self._format_name = format_name
        self._closer = closer
        self._pos = 0
        self._closed = False

    @property
    def format_name(self) -> str:
        return self._format_name

    @property
    def media_size(self) -> int:
        return self._media_size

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
        closer = self._closer
        self._closer = None
        if closer is not None:
            closer()
        # Drop reference so GC can release native handles.
        self._impl = None

    def tell(self) -> int:
        self._ensure_open()
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._ensure_open()
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._media_size + offset
        else:
            raise ValueError(f"unsupported whence: {whence}")
        if new_pos < 0:
            raise ValueError("negative seek position")
        self._impl.seek(new_pos, io.SEEK_SET)
        self._pos = new_pos
        return self._pos

    def read(self, size: int = -1) -> bytes:  # type: ignore[override]
        self._ensure_open()
        if size is None or size < 0:
            to_read = self._media_size - self._pos
        else:
            to_read = min(size, max(0, self._media_size - self._pos))
        if to_read <= 0:
            return b""
        data = self._impl.read(to_read)
        if not data:
            return b""
        self._pos += len(data)
        return data

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        data = self.read(len(buffer))
        n = len(data)
        buffer[:n] = data
        return n

    def write(self, b: Any) -> int:  # type: ignore[override]
        raise io.UnsupportedOperation("disk image streams are read-only")

    def _ensure_open(self) -> None:
        if self._closed or self._impl is None:
            raise ValueError("I/O operation on closed disk image stream")


class ConcatRawStream:
    """Seekable concatenation of raw split pieces (single logical media)."""

    def __init__(self, pieces: list[BinaryIO], sizes: list[int]) -> None:
        if not pieces or len(pieces) != len(sizes):
            raise ValueError("pieces and sizes must be non-empty and aligned")
        if any(s < 0 for s in sizes):
            raise ValueError("piece sizes must be non-negative")
        self._pieces = pieces
        self._sizes = sizes
        self._total = sum(sizes)
        self._pos = 0

    @property
    def media_size(self) -> int:
        return self._total

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._total + offset
        else:
            raise ValueError(f"unsupported whence: {whence}")
        if new_pos < 0:
            raise ValueError("negative seek position")
        self._pos = new_pos
        return self._pos

    def tell(self) -> int:
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self._total - self._pos
        if size <= 0 or self._pos >= self._total:
            return b""
        size = min(size, self._total - self._pos)
        out = bytearray()
        remaining = size
        cursor = self._pos
        while remaining > 0:
            piece_index, offset_in_piece = self._locate(cursor)
            piece = self._pieces[piece_index]
            piece_size = self._sizes[piece_index]
            available = piece_size - offset_in_piece
            chunk = min(remaining, available)
            piece.seek(offset_in_piece, io.SEEK_SET)
            data = piece.read(chunk)
            if not data:
                break
            out.extend(data)
            got = len(data)
            cursor += got
            remaining -= got
            if got < chunk:
                break
        self._pos = cursor
        return bytes(out)

    def close(self) -> None:
        for piece in self._pieces:
            try:
                piece.close()
            except OSError:
                pass
        self._pieces = []

    def _locate(self, absolute: int) -> tuple[int, int]:
        if absolute < 0 or absolute > self._total:
            raise ValueError("offset out of range")
        if absolute == self._total:
            # EOF: point at end of last piece
            return len(self._sizes) - 1, self._sizes[-1]
        offset = absolute
        for index, size in enumerate(self._sizes):
            if offset < size:
                return index, offset
            offset -= size
        raise ValueError("offset out of range")
