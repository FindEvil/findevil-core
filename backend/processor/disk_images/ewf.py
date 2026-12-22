"""EWF / E01 read-only media access via pyewf."""

from __future__ import annotations

import io
from pathlib import Path
from typing import BinaryIO, Sequence, Union

from processor.disk_images.errors import DiskImageError, MissingPieceError, UnsupportedImageError
from processor.disk_images.stream import DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, Sequence[Union[PathLike, BinaryIO]]]


def _require_pyewf():
    try:
        import pyewf
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise DiskImageError(
            "pyewf (libewf-python) is required to open E01/EWF images. "
            "Install libewf-python from requirements.txt."
        ) from exc
    return pyewf


def _is_stream(obj: object) -> bool:
    return hasattr(obj, "read") and hasattr(obj, "seek") and not isinstance(obj, (str, Path, bytes))


def _map_ewf_oserror(exc: OSError) -> DiskImageError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message or "key" in message:
        return UnsupportedImageError(
            "encrypted EWF/E01 image is unsupported in v1; "
            "decrypt the image outside Find Evil Core before upload"
        )
    if "missing segment" in message or "no such file" in message or "segment file" in message:
        return MissingPieceError(f"missing E01/EWF segment file: {exc}")
    return DiskImageError(f"failed to open or read EWF/E01 image: {exc}")


def _validate_full_read(handle, media_size: int) -> None:
    """Probe the last sector so a truncated multi-segment set fails at open."""
    if media_size <= 0:
        return
    offset = max(0, media_size - 1)
    try:
        handle.seek(offset, io.SEEK_SET)
        handle.read(1)
        handle.seek(0, io.SEEK_SET)
    except OSError as exc:
        raise _map_ewf_oserror(exc) from exc


def open_ewf(source: Source) -> DiskImageStream:
    """Open an E01/EWF image (single or multi-segment) as a read-only media stream.

    ``source`` may be:
    - a path to the first segment (``.E01``); siblings are discovered via ``pyewf.glob``
    - an open seekable stream for a single-segment image
    - a sequence of paths or seekable streams for an explicit multi-segment set
    """
    pyewf = _require_pyewf()
    handle = pyewf.handle()
    owned_files: list[BinaryIO] = []

    def closer() -> None:
        try:
            handle.close()
        except Exception:  # pragma: no cover - best effort
            pass
        for fh in owned_files:
            try:
                fh.close()
            except OSError:
                pass

    try:
        if isinstance(source, (str, Path)):
            path = str(source)
            try:
                filenames = list(pyewf.glob(path))
            except OSError as exc:
                raise _map_ewf_oserror(exc) from exc
            if not filenames:
                raise MissingPieceError(f"no E01/EWF segment files found for {path}")
            try:
                handle.open(filenames)
            except OSError as exc:
                raise _map_ewf_oserror(exc) from exc
        elif _is_stream(source):
            stream = source  # type: ignore[assignment]
            try:
                handle.open_file_objects([stream])
            except OSError as exc:
                raise _map_ewf_oserror(exc) from exc
        else:
            items = list(source)  # type: ignore[arg-type]
            if not items:
                raise DiskImageError("EWF open requires at least one segment path or stream")
            if all(isinstance(item, (str, Path)) for item in items):
                filenames = [str(item) for item in items]
                for name in filenames:
                    if not Path(name).is_file():
                        raise MissingPieceError(f"missing E01/EWF segment file: {name}")
                try:
                    handle.open(filenames)
                except OSError as exc:
                    raise _map_ewf_oserror(exc) from exc
            elif all(_is_stream(item) for item in items):
                try:
                    handle.open_file_objects(list(items))
                except OSError as exc:
                    raise _map_ewf_oserror(exc) from exc
            else:
                raise DiskImageError(
                    "EWF multi-segment open requires either all paths or all seekable streams"
                )
    except Exception:
        closer()
        raise

    try:
        media_size = int(handle.get_media_size())
        _validate_full_read(handle, media_size)
    except DiskImageError:
        closer()
        raise
    except OSError as exc:
        closer()
        raise _map_ewf_oserror(exc) from exc

    return DiskImageStream(
        handle,
        media_size=media_size,
        format_name="ewf",
        closer=closer,
    )
