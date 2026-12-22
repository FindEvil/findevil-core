"""Extract Windows host registry hives from an NTFS disk image.

Used after ``$MFT`` / file-listing extract so Confirm details can show the
hostname (and OS when SOFTWARE is readable) instead of falling back to the
object filename. Failures are soft: callers keep the filename fallback.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, BinaryIO, Optional, Sequence, Union

from processor.disk_images.errors import DiskImageError
from processor.disk_images.listing import ListingRow, Source, _open_media, _require_dfir_ntfs
from processor.disk_images.partitions import list_partitions

logger = logging.getLogger(__name__)

PathLike = Union[str, Path]

# Cap each hive so a hostile size claim cannot fill scratch/raw.
DEFAULT_MAX_BYTES_PER_HOST_HIVE = 64 * 1024 * 1024

_HOST_HIVE_NAMES = frozenset({"SYSTEM", "SOFTWARE"})
_HOST_HIVE_PATH_RE = re.compile(r"(?i)(?:^|/)Windows/System32/config/(SYSTEM|SOFTWARE)$")


def _normalize_listing_path(path: str) -> str:
    return (path or "").replace("\\", "/").strip()


def _hive_name_from_listing_path(path: str) -> Optional[str]:
    match = _HOST_HIVE_PATH_RE.search(_normalize_listing_path(path))
    if not match:
        return None
    return match.group(1).upper()


def _iter_hive_targets(
    listing_rows: Sequence[Union[ListingRow, dict[str, Any]]],
) -> list[tuple[int, int, int, str]]:
    """Return (partition_index, entry_number, sequence, hive_name) targets."""
    found: dict[str, tuple[int, int, int, str]] = {}
    for row in listing_rows:
        if isinstance(row, ListingRow):
            full_path = row.full_path
            name = row.name
            partition_index = row.partition_index
            entry_number = row.entry_number
            sequence = row.sequence
            is_deleted = row.is_deleted
            row_type = row.type
        else:
            full_path = str(row.get("full_path") or "")
            name = str(row.get("name") or "")
            partition_index = int(row.get("partition_index") or 0)
            entry_number = int(row.get("entry_number") or 0)
            sequence = int(row.get("sequence") or 0)
            is_deleted = bool(row.get("is_deleted"))
            row_type = str(row.get("type") or "")
        if is_deleted or row_type == "folder":
            continue
        hive_name = _hive_name_from_listing_path(full_path)
        if hive_name is None and name.upper() in _HOST_HIVE_NAMES:
            # Prefer canonical Windows path; bare name is a last resort.
            hive_name = name.upper()
            if "System32/config" not in _normalize_listing_path(full_path).replace("\\", "/"):
                # Avoid picking random files named SYSTEM elsewhere.
                if not _normalize_listing_path(full_path).upper().endswith(f"/CONFIG/{hive_name}"):
                    continue
        if hive_name is None or hive_name in found:
            continue
        found[hive_name] = (partition_index, entry_number, sequence, hive_name)
    return list(found.values())


def _read_unnamed_data(
    file_record: Any,
    *,
    volume: BinaryIO,
    volume_offset: int,
    cluster_size: int,
    Attributes: Any,
    MFT: Any,
    max_bytes: int,
) -> bytes:
    for attr in file_record.attributes():
        if attr.type_code != Attributes.ATTR_TYPE_DATA:
            continue
        if getattr(attr, "name", None):
            continue
        if type(attr) is MFT.AttributeRecordResident:
            data = attr.value or b""
            if len(data) > max_bytes:
                raise DiskImageError(f"host hive exceeds max size ({len(data)} > {max_bytes})")
            return bytes(data)
        if type(attr) is MFT.AttributeRecordNonresident:
            size = int(getattr(attr, "file_size", 0) or 0)
            if size <= 0:
                continue
            if size > max_bytes:
                raise DiskImageError(f"host hive exceeds max size ({size} > {max_bytes})")
            frag = MFT.FragmentedFile(
                volume,
                volume_offset,
                cluster_size,
                attr.data_runs,
                size,
            )
            data = frag.read(size)
            if len(data) != size:
                raise DiskImageError(f"truncated host hive read ({len(data)} of {size} bytes)")
            return data
    raise DiskImageError("host hive has no unnamed $DATA stream")


def extract_host_hives_from_image(
    source: Source,
    raw_folder: PathLike,
    *,
    listing_rows: Sequence[Union[ListingRow, dict[str, Any]]],
    max_bytes_per_hive: int = DEFAULT_MAX_BYTES_PER_HOST_HIVE,
) -> list[str]:
    """Copy SYSTEM/SOFTWARE hives into ``raw_folder/Windows/System32/config``.

    Returns the list of hive basenames written (subset of SYSTEM, SOFTWARE).
    Raises only for programming errors; missing hives return an empty/partial list.
    """
    targets = _iter_hive_targets(listing_rows)
    if not targets:
        return []

    Attributes, MFT = _require_dfir_ntfs()
    raw_root = Path(raw_folder)
    dest_dir = raw_root / "Windows" / "System32" / "config"
    dest_dir.mkdir(parents=True, exist_ok=True)

    by_partition: dict[int, list[tuple[int, int, str]]] = {}
    for partition_index, entry_number, sequence, hive_name in targets:
        by_partition.setdefault(partition_index, []).append((entry_number, sequence, hive_name))

    table = list_partitions(source)
    part_by_index = {p.index: p for p in table.partitions}
    stream, owns = _open_media(source)
    written: list[str] = []
    try:
        for partition_index, items in by_partition.items():
            part = part_by_index.get(partition_index)
            if part is None or not part.processable or part.filesystem != "ntfs":
                continue
            try:
                fs = MFT.FileSystemParser(stream, part.offset)
                parser = MFT.MasterFileTableParser(fs)
            except Exception as exc:  # noqa: BLE001 — soft fail per partition
                logger.info(
                    "host hive: cannot open NTFS MFT for partition %s (%s)",
                    partition_index,
                    type(exc).__name__,
                )
                continue
            for entry_number, sequence, hive_name in items:
                dest = dest_dir / hive_name
                try:
                    record = parser.get_file_record_by_number(entry_number, sequence, False)
                    data = _read_unnamed_data(
                        record,
                        volume=stream,
                        volume_offset=part.offset,
                        cluster_size=fs.cluster_size,
                        Attributes=Attributes,
                        MFT=MFT,
                        max_bytes=max_bytes_per_hive,
                    )
                    dest.write_bytes(data)
                    written.append(hive_name)
                except Exception as exc:  # noqa: BLE001 — soft fail per hive
                    logger.info(
                        "host hive: failed to extract %s from partition %s (%s)",
                        hive_name,
                        partition_index,
                        type(exc).__name__,
                    )
                    try:
                        dest.unlink(missing_ok=True)
                    except OSError:
                        pass
    finally:
        if owns:
            stream.close()
    return written


def extract_host_hives_from_paths(
    piece_paths: Sequence[PathLike],
    raw_folder: PathLike,
    *,
    listing_rows: Sequence[Union[ListingRow, dict[str, Any]]],
    image_format: Optional[str] = None,
    max_bytes_per_hive: int = DEFAULT_MAX_BYTES_PER_HOST_HIVE,
) -> list[str]:
    """Open a disk image from piece paths and extract host hives into ``raw_folder``."""
    from processor.disk_images import open_disk_image

    paths = [Path(p) for p in piece_paths]
    if not paths:
        return []
    source: Union[Path, list[Path]] = paths[0] if len(paths) == 1 else list(paths)
    stream = open_disk_image(source, format=image_format)
    try:
        return extract_host_hives_from_image(
            stream,
            raw_folder,
            listing_rows=listing_rows,
            max_bytes_per_hive=max_bytes_per_hive,
        )
    finally:
        stream.close()
