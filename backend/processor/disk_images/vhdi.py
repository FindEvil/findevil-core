"""VHD / VHDX read-only media access via pyvhdi."""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO, Union

from processor.disk_images.errors import DiskImageError, MissingPieceError, UnsupportedImageError
from processor.disk_images.stream import DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO]


def _require_pyvhdi():
    try:
        import pyvhdi
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise DiskImageError(
            "pyvhdi (libvhdi-python) is required to open VHD/VHDX images. "
            "Install libvhdi-python from requirements.txt."
        ) from exc
    return pyvhdi


def _is_stream(obj: object) -> bool:
    return hasattr(obj, "read") and hasattr(obj, "seek") and not isinstance(obj, (str, Path, bytes))


def _map_vhdi_oserror(exc: OSError) -> DiskImageError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message:
        return UnsupportedImageError(
            "encrypted VHD/VHDX image is unsupported in v1; "
            "decrypt the image outside Find Evil Core before upload"
        )
    if "no such file" in message:
        return MissingPieceError(f"missing VHD/VHDX file: {exc}")
    return DiskImageError(f"failed to open or read VHD/VHDX image: {exc}")


def _reject_unsupported(pyvhdi, handle) -> None:
    disk_type = int(handle.get_disk_type())
    if disk_type == int(pyvhdi.disk_types.DIFFERENTIAL):
        raise UnsupportedImageError("differencing / snapshot VHD/VHDX disks are unsupported in v1")
    parent = handle.get_parent_filename()
    if parent:
        raise UnsupportedImageError(
            f"differencing / snapshot VHD/VHDX disks are unsupported in v1 (parent={parent!r})"
        )


def open_vhdi(source: Source) -> DiskImageStream:
    """Open a VHD or VHDX (fixed or dynamic) as a read-only media stream.

    Differencing disks fail with :class:`UnsupportedImageError`.
    ``source`` is a path or an open seekable stream.
    """
    pyvhdi = _require_pyvhdi()
    handle = None

    def closer() -> None:
        if handle is not None:
            try:
                handle.close()
            except Exception:  # pragma: no cover - best effort
                pass

    try:
        if isinstance(source, (str, Path)):
            path = Path(source)
            if not path.is_file():
                raise MissingPieceError(f"missing VHD/VHDX file: {path}")
            try:
                handle = pyvhdi.open(str(path))
            except OSError as exc:
                raise _map_vhdi_oserror(exc) from exc
        elif _is_stream(source):
            try:
                handle = pyvhdi.open_file_object(source)
            except OSError as exc:
                raise _map_vhdi_oserror(exc) from exc
        else:
            raise DiskImageError("VHD/VHDX open requires a path or seekable stream")

        assert handle is not None
        _reject_unsupported(pyvhdi, handle)
        media_size = int(handle.get_media_size())
        format_name = _format_name_for(source)
        return DiskImageStream(
            handle,
            media_size=media_size,
            format_name=format_name,
            closer=closer,
        )
    except Exception:
        closer()
        raise


def _format_name_for(source: Source) -> str:
    if isinstance(source, (str, Path)):
        suffix = Path(source).suffix.lower()
        if suffix == ".vhdx":
            return "vhdx"
        if suffix == ".vhd":
            return "vhd"
    # Stream opens: callers still get a seekable media view; name is best-effort.
    return "vhdi"
