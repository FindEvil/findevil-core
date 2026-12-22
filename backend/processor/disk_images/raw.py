"""Raw and split-raw read-only media access."""

from __future__ import annotations

import re
from pathlib import Path
from typing import BinaryIO, Sequence, Union

from processor.disk_images.errors import DiskImageError, MissingPieceError
from processor.disk_images.stream import ConcatRawStream, DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, Sequence[Union[PathLike, BinaryIO]]]

# image.dd.001 / image.001 / image.split.00.raw style piece names
_DOT_NNN_RE = re.compile(r"^(?P<stem>.+)\.(?P<idx>\d{3})$", re.IGNORECASE)
_SPLIT_PAIR_RE = re.compile(
    r"^(?P<stem>.+\.split)\.(?P<idx>\d{2})\.(?P<ext>raw|dd|img)$",
    re.IGNORECASE,
)


def _is_stream(obj: object) -> bool:
    return hasattr(obj, "read") and hasattr(obj, "seek") and not isinstance(obj, (str, Path, bytes))


def _discover_split_paths(first: Path) -> list[Path]:
    """Discover consecutive split pieces from the first piece path."""
    name = first.name
    parent = first.parent

    match = _SPLIT_PAIR_RE.match(name)
    if match:
        stem = match.group("stem")
        ext = match.group("ext")
        start = int(match.group("idx"))
        pieces: list[Path] = []
        index = start
        while True:
            candidate = parent / f"{stem}.{index:02d}.{ext}"
            if not candidate.is_file():
                break
            pieces.append(candidate)
            index += 1
        if not pieces:
            raise MissingPieceError(f"missing raw split piece: {first}")
        return pieces

    match = _DOT_NNN_RE.match(name)
    if match:
        stem = match.group("stem")
        start = int(match.group("idx"))
        pieces = []
        index = start
        while True:
            candidate = parent / f"{stem}.{index:03d}"
            if not candidate.is_file():
                break
            pieces.append(candidate)
            index += 1
        if not pieces:
            raise MissingPieceError(f"missing raw split piece: {first}")
        # If only .001 exists and there is no .002, treat as a single-piece split set
        # (still valid). Missing middle pieces are detected when the caller passes an
        # explicit incomplete sequence.
        return pieces

    if not first.is_file():
        raise MissingPieceError(f"missing raw image file: {first}")
    return [first]


def open_raw(source: Source) -> DiskImageStream:
    """Open a raw disk image (single file or split set) as a read-only stream.

    ``source`` may be a path, an open seekable stream, or a sequence of paths /
    streams for an explicit split set (``.001``, ``.002``, …).
    """
    owned: list[BinaryIO] = []

    def closer() -> None:
        for fh in owned:
            try:
                fh.close()
            except OSError:
                pass

    try:
        if isinstance(source, (str, Path)):
            paths = _discover_split_paths(Path(source))
            files: list[BinaryIO] = []
            sizes: list[int] = []
            for path in paths:
                if not path.is_file():
                    raise MissingPieceError(f"missing raw split piece: {path}")
                fh = path.open("rb")
                owned.append(fh)
                files.append(fh)
                sizes.append(path.stat().st_size)
            concat = ConcatRawStream(files, sizes)
            return DiskImageStream(
                concat,
                media_size=concat.media_size,
                format_name="raw",
                closer=closer,
            )

        if _is_stream(source):
            stream = source  # type: ignore[assignment]
            # Single stream: size via seek/end.
            pos = stream.tell()
            stream.seek(0, 2)
            size = stream.tell()
            stream.seek(pos, 0)
            return DiskImageStream(
                stream,
                media_size=size,
                format_name="raw",
                closer=None,
            )

        items = list(source)  # type: ignore[arg-type]
        if not items:
            raise DiskImageError("raw open requires at least one path or stream")

        files = []
        sizes = []
        if all(isinstance(item, (str, Path)) for item in items):
            for item in items:
                path = Path(item)
                if not path.is_file():
                    raise MissingPieceError(f"missing raw split piece: {path}")
                fh = path.open("rb")
                owned.append(fh)
                files.append(fh)
                sizes.append(path.stat().st_size)
        elif all(_is_stream(item) for item in items):
            for item in items:
                stream = item  # type: ignore[assignment]
                pos = stream.tell()
                stream.seek(0, 2)
                size = stream.tell()
                stream.seek(pos, 0)
                files.append(stream)
                sizes.append(size)
        else:
            raise DiskImageError(
                "raw multi-piece open requires either all paths or all seekable streams"
            )

        concat = ConcatRawStream(files, sizes)
        return DiskImageStream(
            concat,
            media_size=concat.media_size,
            format_name="raw",
            closer=closer,
        )
    except Exception:
        closer()
        raise
