"""VMDK read-only media access via pyvmdk (descriptor extent list)."""

from __future__ import annotations

import io
import re
from pathlib import Path
from typing import BinaryIO, Optional, Sequence, Union

from processor.disk_images.errors import DiskImageError, MissingPieceError, UnsupportedImageError
from processor.disk_images.stream import DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO]

_PARENT_CID_RE = re.compile(r"(?im)^\s*parentCID\s*=\s*(?P<cid>[0-9a-fA-F]+)\s*$")
_EXTENT_RE = re.compile(r'(?im)^\s*(?:RW|RDONLY|NOACCESS)\s+\d+\s+\S+\s+"(?P<name>[^"]+)"')


def _require_pyvmdk():
    try:
        import pyvmdk
    except ImportError as exc:  # pragma: no cover - env misconfig
        raise DiskImageError(
            "pyvmdk (libvmdk-python) is required to open VMDK images. "
            "Install libvmdk-python from requirements.txt."
        ) from exc
    return pyvmdk


def _is_stream(obj: object) -> bool:
    return hasattr(obj, "read") and hasattr(obj, "seek") and not isinstance(obj, (str, Path, bytes))


def _map_vmdk_oserror(exc: OSError) -> DiskImageError:
    message = str(exc).lower()
    if "encrypt" in message or "password" in message:
        return UnsupportedImageError(
            "encrypted VMDK image is unsupported in v1; "
            "decrypt the image outside Find Evil Core before upload"
        )
    if "no such file" in message or "unable to open extent" in message:
        return MissingPieceError(f"missing VMDK extent file: {exc}")
    return DiskImageError(f"failed to open or read VMDK image: {exc}")


def _descriptor_text_from_path(path: Path) -> Optional[str]:
    raw = path.read_bytes()[:8192]
    if raw.startswith(b"# Disk DescriptorFile") or b"# Disk DescriptorFile" in raw[:256]:
        return raw.decode("utf-8", errors="replace")
    # Monolithic sparse embeds the descriptor after the sparse header; pyvmdk
    # still exposes extent descriptors after open.
    return None


def _reject_snapshot_from_descriptor(text: str) -> None:
    match = _PARENT_CID_RE.search(text)
    if match and match.group("cid").lower() != "ffffffff":
        raise UnsupportedImageError(
            "differencing / snapshot VMDK disks are unsupported in v1 "
            f"(parentCID={match.group('cid')})"
        )


def _extent_names_from_descriptor(text: str) -> list[str]:
    return [m.group("name") for m in _EXTENT_RE.finditer(text)]


def _assert_extents_present(descriptor_path: Path, extent_names: Sequence[str]) -> None:
    parent = descriptor_path.parent
    for name in extent_names:
        # Extent names are relative to the descriptor directory (Spec v3.1).
        candidate = Path(name)
        path = candidate if candidate.is_absolute() else parent / candidate
        if not path.is_file():
            raise MissingPieceError(
                f"missing VMDK extent listed in descriptor: {name} (looked for {path})"
            )


def open_vmdk(
    source: Source,
    *,
    extent_streams: Optional[Sequence[BinaryIO]] = None,
) -> DiskImageStream:
    """Open a VMDK (single-file or split/two-file) as a read-only media stream.

    Split sets are grouped from the **descriptor extent list**, not from
    filename patterns. A missing extent fails with :class:`MissingPieceError`.
    Snapshots / disks with a parent CID fail with :class:`UnsupportedImageError`.

    ``source`` is a path to the descriptor (or monolithic sparse) or a seekable
    stream. For stream opens of split disks, pass ``extent_streams`` in descriptor
    order (including the descriptor stream itself when extents are embedded).
    """
    pyvmdk = _require_pyvmdk()
    handle = pyvmdk.handle()

    def closer() -> None:
        try:
            handle.close()
        except Exception:  # pragma: no cover - best effort
            pass

    try:
        if isinstance(source, (str, Path)):
            path = Path(source)
            if not path.is_file():
                raise MissingPieceError(f"missing VMDK file: {path}")

            text = _descriptor_text_from_path(path)
            if text is not None:
                _reject_snapshot_from_descriptor(text)
                extent_names = _extent_names_from_descriptor(text)
                # Extent list may name the same file (monolithic) or siblings.
                external = [n for n in extent_names if Path(n).name != path.name]
                if external:
                    _assert_extents_present(path, external)

            try:
                handle.open(str(path))
            except OSError as exc:
                raise _map_vmdk_oserror(exc) from exc

            parent_name = handle.get_parent_filename()
            if parent_name:
                raise UnsupportedImageError(
                    "differencing / snapshot VMDK disks are unsupported in v1 "
                    f"(parent={parent_name!r})"
                )
            parent_cid = handle.get_parent_content_identifier()
            # 0xffffffff means no parent for sparse VMDK.
            if parent_cid is not None and (int(parent_cid) & 0xFFFFFFFF) != 0xFFFFFFFF:
                raise UnsupportedImageError(
                    "differencing / snapshot VMDK disks are unsupported in v1 "
                    f"(parent_content_identifier={int(parent_cid) & 0xFFFFFFFF:#x})"
                )

            try:
                handle.open_extent_data_files()
            except OSError as exc:
                raise _map_vmdk_oserror(exc) from exc

        elif _is_stream(source):
            # Peek descriptor text for snapshot / extent checks when possible.
            stream = source  # type: ignore[assignment]
            pos = stream.tell()
            peek = stream.read(8192)
            stream.seek(pos, io.SEEK_SET)
            try:
                text = peek.decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - binary sparse header
                text = ""
            if text.lstrip().startswith("# Disk DescriptorFile"):
                _reject_snapshot_from_descriptor(text)

            try:
                handle.open_file_object(stream)
            except OSError as exc:
                raise _map_vmdk_oserror(exc) from exc

            parent_name = handle.get_parent_filename()
            if parent_name:
                raise UnsupportedImageError(
                    "differencing / snapshot VMDK disks are unsupported in v1 "
                    f"(parent={parent_name!r})"
                )

            try:
                if extent_streams is not None:
                    handle.open_extent_data_files_as_file_objects(list(extent_streams))
                else:
                    # Monolithic sparse: extent data is in the same stream.
                    stream.seek(0, io.SEEK_SET)
                    handle.open_extent_data_files_as_file_objects([stream])
            except OSError as exc:
                raise _map_vmdk_oserror(exc) from exc
        else:
            raise DiskImageError("VMDK open requires a path or seekable stream")

        media_size = int(handle.get_media_size())
        return DiskImageStream(
            handle,
            media_size=media_size,
            format_name="vmdk",
            closer=closer,
        )
    except Exception:
        closer()
        raise
