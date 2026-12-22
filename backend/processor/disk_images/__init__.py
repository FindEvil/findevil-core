"""Read-only disk image readers, partition detection, $MFT listing, and ingest.

Library surface for #509/#510/#511/#512 / Spec v3.1, plus container metadata
(#539 / Spec v2). Each opener, :func:`list_partitions`, and
:func:`extract_and_list_image` accepts a filesystem path or an open seekable
stream (stream-input addendum for #506 Veeam). Ticket #512 wires
:func:`processor.disk_images.ingest.run_extracting_image_phase` into the
``ingest`` queue ``extracting_image`` phase. :func:`read_container_metadata`
is the typed metadata seam for Evidence details.
"""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO, Optional, Sequence, Union

from processor.disk_images.errors import (
    BitLockerVolumeError,
    CorruptPartitionTableError,
    DiskImageError,
    MftExtractError,
    MftTooLargeError,
    MissingPieceError,
    UnsupportedImageError,
)
from processor.disk_images.ewf import open_ewf
from processor.disk_images.listing import (
    SOURCE_DIRECTORY_WALK,
    SOURCE_MFT,
    ExtractedMft,
    ImageListingResult,
    ListingRow,
    build_listing_from_mft,
    default_scratch_root,
    extract_and_list_image,
)
from processor.disk_images.metadata import (
    STATUS_OK,
    STATUS_PARTIAL,
    STATUS_UNAVAILABLE,
    ContainerMetadata,
    MetadataField,
    read_container_metadata,
)
from processor.disk_images.partitions import Partition, PartitionTable, list_partitions
from processor.disk_images.raw import open_raw
from processor.disk_images.stream import DiskImageStream
from processor.disk_images.vhdi import open_vhdi
from processor.disk_images.vmdk import open_vmdk

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, Sequence[Union[PathLike, BinaryIO]]]

__all__ = [
    "BitLockerVolumeError",
    "ContainerMetadata",
    "CorruptPartitionTableError",
    "DiskImageError",
    "DiskImageStream",
    "ExtractedMft",
    "ImageListingResult",
    "ListingRow",
    "MetadataField",
    "MftExtractError",
    "MftTooLargeError",
    "MissingPieceError",
    "Partition",
    "PartitionTable",
    "SOURCE_DIRECTORY_WALK",
    "SOURCE_MFT",
    "STATUS_OK",
    "STATUS_PARTIAL",
    "STATUS_UNAVAILABLE",
    "UnsupportedImageError",
    "build_listing_from_mft",
    "default_scratch_root",
    "extract_and_list_image",
    "list_partitions",
    "open_disk_image",
    "open_ewf",
    "open_raw",
    "open_vhdi",
    "open_vmdk",
    "read_container_metadata",
]


def open_disk_image(
    source: Source,
    *,
    format: Optional[str] = None,
    extent_streams: Optional[Sequence[BinaryIO]] = None,
) -> DiskImageStream:
    """Open a disk image and return a read-only seekable media stream.

    When ``format`` is omitted and ``source`` is a path, signatures / extensions
    select the reader. Stream sources without ``format`` are sniffed from the
    leading bytes (and, for VHD footers, the trailing cookie).
    """
    fmt = (format or "").strip().lower() or None
    if fmt in {"e01", "ewf", "ex01", "s01"}:
        return open_ewf(source)
    if fmt in {"raw", "dd", "img", "split_raw"}:
        return open_raw(source)
    if fmt in {"vhd", "vhdx", "vhdi"}:
        if not _is_single_source(source):
            raise DiskImageError("VHD/VHDX open requires a single path or stream")
        return open_vhdi(source)  # type: ignore[arg-type]
    if fmt == "vmdk":
        if not _is_single_source(source):
            raise DiskImageError("VMDK open requires a single path or stream")
        return open_vmdk(source, extent_streams=extent_streams)  # type: ignore[arg-type]

    sniffed = _sniff_format(source)
    if sniffed == "ewf":
        return open_ewf(source)
    if sniffed in {"vhd", "vhdx"}:
        return open_vhdi(source)  # type: ignore[arg-type]
    if sniffed == "vmdk":
        return open_vmdk(source, extent_streams=extent_streams)  # type: ignore[arg-type]
    if sniffed == "raw":
        return open_raw(source)
    raise DiskImageError(
        "unable to detect disk image format; pass format= ('ewf', 'raw', 'vhd', 'vhdx', or 'vmdk')"
    )


def _is_single_source(source: Source) -> bool:
    if isinstance(source, (str, Path)):
        return True
    if (
        hasattr(source, "read")
        and hasattr(source, "seek")
        and not isinstance(source, (bytes, bytearray))
    ):
        return True
    return False


def _sniff_format(source: Source) -> Optional[str]:
    if isinstance(source, (str, Path)):
        path = Path(source)
        suffix = path.suffix.lower()
        if suffix in {".e01", ".ex01", ".s01", ".l01", ".lx01"}:
            return "ewf"
        if suffix == ".vhdx":
            return "vhdx"
        if suffix == ".vhd":
            return "vhd"
        if suffix == ".vmdk":
            return "vmdk"
        if suffix in {".dd", ".raw", ".img", ".001"}:
            return "raw"
        # Fall through to magic bytes.
        header = _read_path_header(path, 64)
        magic = _magic_format(header)
        if magic:
            return magic
        if suffix == ".vhd" or _vhd_footer_cookie(path):
            return "vhd"
        return None

    if hasattr(source, "read") and hasattr(source, "seek"):
        stream = source  # type: ignore[assignment]
        pos = stream.tell()
        header = stream.read(64)
        stream.seek(pos, 0)
        magic = _magic_format(header)
        if magic:
            return magic
        # Fixed VHD: cookie only in footer.
        stream.seek(0, 2)
        size = stream.tell()
        if size >= 512:
            stream.seek(size - 512, 0)
            footer = stream.read(512)
            stream.seek(pos, 0)
            if footer.startswith(b"conectix"):
                return "vhd"
        stream.seek(pos, 0)
        return None

    # Explicit multi-piece sequences are treated as split raw / EWF by caller.
    return "raw"


def _read_path_header(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(size)
    except OSError:
        return b""


def _vhd_footer_cookie(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            fh.seek(-512, 2)
            return fh.read(8) == b"conectix"
    except OSError:
        return False


def _magic_format(header: bytes) -> Optional[str]:
    if header.startswith(b"EVF\x09\x0d\x0a\xff\x00"):
        return "ewf"
    if header.startswith(b"vhdxfile"):
        return "vhdx"
    if header.startswith(b"conectix"):
        return "vhd"
    if header.startswith(b"KDMV"):
        return "vmdk"
    if header.lstrip().startswith(b"# Disk DescriptorFile"):
        return "vmdk"
    return None
