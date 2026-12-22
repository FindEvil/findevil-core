"""Partition layout + filesystem sniff on container metadata (#541)."""

from __future__ import annotations

import io
import struct
import uuid
from typing import Any, BinaryIO, Optional

from processor.disk_images import open_disk_image
from processor.disk_images.errors import BitLockerVolumeError, CorruptPartitionTableError
from processor.disk_images.filesystem_sniff import sniff_filesystem_at_offset
from processor.disk_images.metadata import MetadataField
from processor.disk_images.partitions import (
    _MBR_TYPE_NAMES,  # type: ignore[attr-defined]
    SECTOR,
    PartitionTable,
    _uuid_from_gpt_bytes,  # type: ignore[attr-defined]
    list_partitions,
)
from processor.disk_images.readonly_counted import ByteBudget, ReadCapExceeded, ReadOnlyCountedIO

_GUID_BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")

_PARTITION_FS_DISPLAY = {
    "fat12": "FAT12",
    "fat16": "FAT16",
    "fat32": "FAT32",
    "fat": "FAT",
    "ntfs": "NTFS",
    "exfat": "exFAT",
}


def attach_partition_layout(
    source: Any,
    *,
    detected_format: str,
    budget: ByteBudget,
    owned: list[ReadOnlyCountedIO],
    fields: dict[str, MetadataField],
) -> Optional[str]:
    """Populate layout fields on ``fields``. Return partial reason_code or None."""
    try:
        image = open_disk_image(source, format=_open_format(detected_format))
    except Exception:
        return None
    try:
        wrapper = ReadOnlyCountedIO(image, budget)
        owned.append(wrapper)
        try:
            table = list_partitions(wrapper, for_metadata=True)
        except ReadCapExceeded:
            raise
        except BitLockerVolumeError:
            table = _bare_bitlocker_table(wrapper)
        except CorruptPartitionTableError:
            return None

        sector_size = _logical_sector_size(wrapper)
        media_size = _media_size(wrapper)
        try:
            layout_fields = _table_to_metadata(table, wrapper, sector_size, media_size)
        except ReadCapExceeded:
            raise
        except Exception:
            return None
        fields.update(layout_fields)
        return None
    finally:
        try:
            image.close()
        except Exception:
            pass


def _open_format(detected_format: str) -> Optional[str]:
    if detected_format == "ewf":
        return "ewf"
    if detected_format == "raw":
        return None
    return detected_format


def _media_size(stream: BinaryIO) -> int:
    pos = stream.tell()
    stream.seek(0, io.SEEK_END)
    size = int(stream.tell())
    stream.seek(pos, io.SEEK_SET)
    return size


def _logical_sector_size(stream: BinaryIO) -> int:
    pos = stream.tell()
    try:
        stream.seek(4096, io.SEEK_SET)
        if stream.read(8) == b"EFI PART":
            return 4096
        stream.seek(512, io.SEEK_SET)
        if stream.read(8) == b"EFI PART":
            return 512
    except OSError:
        return 512
    finally:
        try:
            stream.seek(pos, io.SEEK_SET)
        except OSError:
            pass
    return 512


def _bare_bitlocker_table(stream: BinaryIO) -> PartitionTable:
    from processor.disk_images.partitions import Partition

    size = _media_size(stream)
    part = Partition(
        index=0,
        offset=0,
        size=size,
        filesystem="bitlocker",
        processable=False,
        scheme="bare",
        type_id="bitlocker",
        note="BitLocker (encrypted)",
    )
    return PartitionTable(scheme="bare", partitions=(part,))


def _table_to_metadata(
    table: PartitionTable,
    stream: BinaryIO,
    sector_size: int,
    media_size: int,
) -> dict[str, MetadataField]:
    records: list[dict[str, Any]] = []
    gpt_disk_id: Optional[str] = None
    if table.scheme == "gpt":
        gpt_disk_id = _read_gpt_disk_id(stream, sector_size)

    for part in table.partitions:
        rec = _partition_record(part, stream, sector_size, table.scheme)
        records.append(rec)

    out: dict[str, MetadataField] = {
        "partition_table_type": MetadataField(table.scheme),
        "logical_sector_size": MetadataField(sector_size),
        "disk_size_bytes": MetadataField(media_size),
        "partitions": MetadataField(records),
    }
    if gpt_disk_id:
        out["gpt_disk_id"] = MetadataField(gpt_disk_id)
    return out


def _read_bytes(stream: BinaryIO, offset: int, size: int) -> bytes:
    stream.seek(offset, io.SEEK_SET)
    data = stream.read(size) or b""
    if len(data) < size:
        raise OSError(f"short read at {offset}")
    return data


def _read_available(stream: BinaryIO, offset: int, size: int) -> bytes:
    """Read up to ``size`` bytes without raising when the image ends early."""
    stream.seek(offset, io.SEEK_SET)
    return stream.read(size) or b""


def _read_gpt_disk_id(stream: BinaryIO, sector_size: int) -> Optional[str]:
    try:
        header = _read_bytes(stream, sector_size, sector_size)
        if not header.startswith(b"EFI PART"):
            return None
        if len(header) < 72:
            return None
        return str(_uuid_from_gpt_bytes(header[56:72])).upper()
    except Exception:
        return None


def _partition_record(
    part: Any,
    stream: BinaryIO,
    sector_size: int,
    scheme: str,
) -> dict[str, Any]:
    sniff_cap = min(2048, max(part.size, 512))
    boot = _read_available(stream, part.offset, sniff_cap)
    sniff = sniff_filesystem_at_offset(boot)
    fs_name = sniff.display_name
    fs_code = sniff.filesystem
    if part.filesystem == "bitlocker":
        fs_name = "BitLocker (encrypted)"
        fs_code = "bitlocker"
    elif sniff.filesystem != "unknown":
        fs_name = sniff.display_name
    elif part.filesystem not in ("unknown", "bitlocker"):
        fs_code = part.filesystem
        fs_name = _PARTITION_FS_DISPLAY.get(part.filesystem, part.filesystem.upper())

    rec: dict[str, Any] = {
        "index": part.index,
        "start_offset_bytes": part.offset,
        "size_bytes": part.size,
        "filesystem": fs_name,
        "filesystem_code": fs_code,
        "scheme": scheme,
        "type_id": part.type_id,
    }
    if sniff.volume_label:
        rec["volume_label"] = sniff.volume_label
    if sniff.volume_serial:
        rec["volume_serial"] = sniff.volume_serial
    if part.note:
        rec["note"] = part.note

    if scheme == "mbr":
        rec.update(_mbr_entry_fields(stream, part))
    if scheme == "gpt":
        rec.update(_gpt_entry_fields(stream, part, sector_size))

    if sniff.filesystem == "unknown":
        table_name = rec.get("mbr_type_name") or rec.get("gpt_type_name")
        if table_name and table_name != "unknown":
            rec["filesystem"] = str(table_name)

    return rec


def _mbr_entry_fields(stream: BinaryIO, part: Any) -> dict[str, Any]:
    sector0 = _read_bytes(stream, 0, SECTOR)
    for slot in range(4):
        entry = sector0[446 + slot * 16 : 446 + (slot + 1) * 16]
        start_lba = struct.unpack_from("<I", entry, 8)[0]
        if start_lba * SECTOR == part.offset:
            part_type = entry[4]
            name = _MBR_TYPE_NAMES.get(part_type, "unknown")
            return {
                "bootable": bool(entry[0] & 0x80),
                "mbr_type_byte": f"0x{part_type:02x}",
                "mbr_type_name": name,
                "start_lba": start_lba,
                "sector_count": struct.unpack_from("<I", entry, 12)[0],
            }
    return {}


def _gpt_entry_fields(stream: BinaryIO, part: Any, sector_size: int) -> dict[str, Any]:
    try:
        header = _read_bytes(stream, sector_size, sector_size)
        entry_lba = struct.unpack_from("<Q", header, 72)[0]
        entry_size = struct.unpack_from("<I", header, 84)[0]
        num_entries = struct.unpack_from("<I", header, 80)[0]
        array_off = entry_lba * sector_size
        for idx in range(num_entries):
            entry = _read_bytes(stream, array_off + idx * entry_size, entry_size)
            start = struct.unpack_from("<Q", entry, 32)[0]
            if start * sector_size != part.offset:
                continue
            end = struct.unpack_from("<Q", entry, 40)[0]
            type_guid = _uuid_from_gpt_bytes(entry[0:16])
            unique = _uuid_from_gpt_bytes(entry[16:32])
            name_utf16 = entry[56:128]
            try:
                part_name = name_utf16.decode("utf-16-le").split("\x00", 1)[0].strip()
            except UnicodeDecodeError:
                part_name = ""
            attrs = struct.unpack_from("<Q", entry, 48)[0]
            type_name = "Basic data partition" if type_guid == _GUID_BASIC_DATA else str(type_guid)
            return {
                "gpt_type_guid": str(type_guid).upper(),
                "gpt_type_name": type_name,
                "gpt_unique_id": str(unique).upper(),
                "gpt_name": part_name or None,
                "gpt_attributes": attrs,
                "first_lba": start,
                "last_lba": end,
            }
    except Exception:
        return {}
    return {}
