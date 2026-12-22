"""Partition detection for disk image media streams (#510 / Spec v3.1).

Detects MBR, GPT, and bare NTFS volumes. NTFS partitions are marked
processable; other file systems are listed as not supported in v1.
BitLocker (``-FVE-FS-``) raises :class:`BitLockerVolumeError`.

Entry point accepts a filesystem path or an open seekable stream (stream-input
addendum for #506 Veeam). Not wired into ingest yet.
"""

from __future__ import annotations

import io
import struct
import uuid
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional, Union

from processor.disk_images.errors import (
    BitLockerVolumeError,
    CorruptPartitionTableError,
    DiskImageError,
)
from processor.disk_images.stream import DiskImageStream

PathLike = Union[str, Path]
Source = Union[PathLike, BinaryIO, DiskImageStream]

SECTOR = 512
_MBR_SIGNATURE = b"\x55\xaa"
_NTFS_OEM = b"NTFS    "
_BITLOCKER_OEM = b"-FVE-FS-"
_GPT_SIGNATURE = b"EFI PART"
_GPT_HEADER_SIZE = 92
_GPT_ENTRY_SIZE = 128

# Microsoft Basic Data Partition (NTFS/exFAT/etc. on GPT).
_GUID_BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
_GUID_UNUSED = uuid.UUID(int=0)

# Common MBR type codes → display name (FS still sniffed from boot sector).
_MBR_TYPE_NAMES = {
    0x01: "fat12",
    0x04: "fat16",
    0x06: "fat16",
    0x07: "ntfs",  # also HPFS/exFAT historically; boot OEM decides
    0x0B: "fat32",
    0x0C: "fat32",
    0x0E: "fat16",
    0x0F: "extended",
    0x05: "extended",
    0x11: "fat12",
    0x14: "fat16",
    0x16: "fat16",
    0x17: "ntfs",
    0x1B: "fat32",
    0x1C: "fat32",
    0x82: "linux_swap",
    0x83: "linux",
    0x8E: "lvm",
    0xA5: "freebsd",
    0xA6: "openbsd",
    0xA9: "netbsd",
    0xAF: "hfs",
    0xEE: "gpt_protective",
    0xEF: "efi_system",
    0xFB: "vmfs",
    0xFD: "linux_raid",
}

_NOT_SUPPORTED = "not supported in v1"


@dataclass(frozen=True)
class Partition:
    """One partition or bare volume discovered on media."""

    index: int
    offset: int
    size: int
    filesystem: str
    processable: bool
    scheme: str  # "mbr", "gpt", or "bare"
    type_id: str  # MBR hex type (e.g. "0x07") or GPT type GUID
    note: Optional[str] = None


@dataclass(frozen=True)
class PartitionTable:
    """Result of :func:`list_partitions`."""

    scheme: str
    partitions: tuple[Partition, ...]


def list_partitions(source: Source, *, for_metadata: bool = False) -> PartitionTable:
    """Detect partitions on disk image media.

    ``source`` may be a path, an open seekable stream, or a
    :class:`DiskImageStream` from the image readers. The stream is not closed.

    When ``for_metadata`` is True, BitLocker volumes are listed (never opened)
    instead of raising :class:`BitLockerVolumeError`.
    """
    stream, owns = _open_source(source)
    try:
        return _detect(stream, for_metadata=for_metadata)
    finally:
        if owns:
            stream.close()


def _open_source(source: Source) -> tuple[BinaryIO, bool]:
    if isinstance(source, DiskImageStream):
        return source, False
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise DiskImageError(f"disk image path not found: {path}")
        return path.open("rb"), True
    if hasattr(source, "read") and hasattr(source, "seek"):
        return source, False  # type: ignore[return-value]
    raise DiskImageError("list_partitions requires a path or seekable stream")


def _detect(stream: BinaryIO, *, for_metadata: bool = False) -> PartitionTable:
    media_size = _media_size(stream)
    if media_size < SECTOR:
        raise CorruptPartitionTableError(
            "media too small for a partition table or volume boot sector"
        )

    sector0 = _read_at(stream, 0, SECTOR)
    oem = _oem_name(sector0)

    # Bare BitLocker volume (no partition table).
    if oem == _BITLOCKER_OEM:
        if for_metadata:
            part = Partition(
                index=0,
                offset=0,
                size=media_size,
                filesystem="bitlocker",
                processable=False,
                scheme="bare",
                type_id="bitlocker",
                note="BitLocker (encrypted)",
            )
            return PartitionTable(scheme="bare", partitions=(part,))
        raise BitLockerVolumeError(
            "BitLocker volume detected (OEM ID -FVE-FS-); BitLocker unlock is unsupported in v1"
        )

    # Bare NTFS volume (no partition table).
    if _is_ntfs_boot(sector0):
        part = Partition(
            index=0,
            offset=0,
            size=media_size,
            filesystem="ntfs",
            processable=True,
            scheme="bare",
            type_id="bare-ntfs",
            note=None,
        )
        return PartitionTable(scheme="bare", partitions=(part,))

    # GPT: protective MBR (type 0xEE) and/or EFI PART at LBA 1.
    if _has_gpt_protective_mbr(sector0) or _looks_like_gpt_header_lba1(stream, media_size):
        return _parse_gpt(stream, media_size, sector0, for_metadata=for_metadata)

    # Classic MBR with at least one non-empty primary entry.
    if _has_mbr_signature(sector0) and _mbr_has_entries(sector0):
        return _parse_mbr(stream, media_size, sector0, for_metadata=for_metadata)

    if _has_mbr_signature(sector0):
        # 55 AA present but no partitions and not a known volume OEM.
        raise CorruptPartitionTableError(
            "MBR signature present but no partition entries and no recognizable volume boot sector"
        )

    raise CorruptPartitionTableError(
        "no MBR, GPT, or recognizable NTFS/BitLocker volume boot sector found"
    )


def _parse_mbr(
    stream: BinaryIO, media_size: int, sector0: bytes, *, for_metadata: bool = False
) -> PartitionTable:
    if not _has_mbr_signature(sector0):
        raise CorruptPartitionTableError("invalid MBR boot signature")

    partitions: list[Partition] = []
    index = 0
    for slot in range(4):
        entry = sector0[446 + slot * 16 : 446 + (slot + 1) * 16]
        part_type = entry[4]
        start_lba = struct.unpack_from("<I", entry, 8)[0]
        num_sectors = struct.unpack_from("<I", entry, 12)[0]
        if part_type == 0 or num_sectors == 0:
            continue
        if part_type == 0xEE:
            # Protective GPT entry on a disk we somehow didn't classify as GPT.
            raise CorruptPartitionTableError(
                "protective GPT MBR entry (0xEE) without a valid GPT header"
            )

        offset = start_lba * SECTOR
        size = num_sectors * SECTOR
        if offset >= media_size:
            raise CorruptPartitionTableError(
                f"MBR partition {index} start LBA {start_lba} is past end of media"
            )
        # Clamp size to media (some images truncate trailing free space).
        size = min(size, media_size - offset)

        filesystem, processable, note = _classify_volume(
            stream, offset, size, for_metadata=for_metadata
        )
        type_name = _MBR_TYPE_NAMES.get(part_type, "unknown")
        if filesystem == "unknown" and type_name not in {"unknown", "extended", "gpt_protective"}:
            filesystem = type_name
            if filesystem != "ntfs":
                processable = False
                note = _NOT_SUPPORTED

        partitions.append(
            Partition(
                index=index,
                offset=offset,
                size=size,
                filesystem=filesystem,
                processable=processable,
                scheme="mbr",
                type_id=f"0x{part_type:02x}",
                note=note,
            )
        )
        index += 1

    if not partitions:
        raise CorruptPartitionTableError("MBR has no usable partition entries")
    return PartitionTable(scheme="mbr", partitions=tuple(partitions))


def _parse_gpt(
    stream: BinaryIO, media_size: int, sector0: bytes, *, for_metadata: bool = False
) -> PartitionTable:
    if media_size < 2 * SECTOR:
        raise CorruptPartitionTableError("media too small for a GPT header")

    header = _read_at(stream, SECTOR, SECTOR)
    if not header.startswith(_GPT_SIGNATURE):
        raise CorruptPartitionTableError(
            "protective GPT MBR present but GPT header signature missing at LBA 1"
        )

    header_size = struct.unpack_from("<I", header, 12)[0]
    if header_size < _GPT_HEADER_SIZE or header_size > SECTOR:
        raise CorruptPartitionTableError(f"invalid GPT header size: {header_size}")

    stored_crc = struct.unpack_from("<I", header, 16)[0]
    header_for_crc = bytearray(header[:header_size])
    struct.pack_into("<I", header_for_crc, 16, 0)
    actual_crc = zlib.crc32(header_for_crc) & 0xFFFFFFFF
    if actual_crc != stored_crc:
        raise CorruptPartitionTableError(
            f"GPT header CRC32 mismatch (stored=0x{stored_crc:08x}, computed=0x{actual_crc:08x})"
        )

    part_entry_lba = struct.unpack_from("<Q", header, 72)[0]
    num_entries = struct.unpack_from("<I", header, 80)[0]
    entry_size = struct.unpack_from("<I", header, 84)[0]
    array_crc_stored = struct.unpack_from("<I", header, 88)[0]

    if entry_size < 128 or entry_size > 512:
        raise CorruptPartitionTableError(f"invalid GPT partition entry size: {entry_size}")
    if num_entries == 0 or num_entries > 128:
        raise CorruptPartitionTableError(f"invalid GPT partition entry count: {num_entries}")

    array_bytes = num_entries * entry_size
    array_offset = part_entry_lba * SECTOR
    if array_offset + array_bytes > media_size:
        raise CorruptPartitionTableError("GPT partition entry array extends past end of media")

    array = _read_at(stream, array_offset, array_bytes)
    array_crc = zlib.crc32(array) & 0xFFFFFFFF
    if array_crc != array_crc_stored:
        raise CorruptPartitionTableError(
            f"GPT partition array CRC32 mismatch (stored=0x{array_crc_stored:08x}, "
            f"computed=0x{array_crc:08x})"
        )

    partitions: list[Partition] = []
    index = 0
    for i in range(num_entries):
        entry = array[i * entry_size : (i + 1) * entry_size]
        type_guid = _uuid_from_gpt_bytes(entry[0:16])
        if type_guid == _GUID_UNUSED:
            continue
        start_lba = struct.unpack_from("<Q", entry, 32)[0]
        end_lba = struct.unpack_from("<Q", entry, 40)[0]
        if end_lba < start_lba:
            raise CorruptPartitionTableError(f"GPT partition {index} has end LBA before start LBA")
        offset = start_lba * SECTOR
        size = (end_lba - start_lba + 1) * SECTOR
        if offset >= media_size:
            raise CorruptPartitionTableError(
                f"GPT partition {index} start LBA {start_lba} is past end of media"
            )
        size = min(size, media_size - offset)

        filesystem, processable, note = _classify_volume(
            stream, offset, size, for_metadata=for_metadata
        )
        partitions.append(
            Partition(
                index=index,
                offset=offset,
                size=size,
                filesystem=filesystem,
                processable=processable,
                scheme="gpt",
                type_id=str(type_guid).upper(),
                note=note,
            )
        )
        index += 1

    if not partitions:
        raise CorruptPartitionTableError("GPT has no usable partition entries")
    return PartitionTable(scheme="gpt", partitions=tuple(partitions))


def _classify_volume(
    stream: BinaryIO, offset: int, size: int, *, for_metadata: bool = False
) -> tuple[str, bool, Optional[str]]:
    """Return (filesystem, processable, note) for the volume at offset."""
    if size < SECTOR:
        return "unknown", False, _NOT_SUPPORTED
    boot = _read_at(stream, offset, SECTOR)
    oem = _oem_name(boot)

    if oem == _BITLOCKER_OEM:
        if for_metadata:
            return "bitlocker", False, "BitLocker (encrypted)"
        raise BitLockerVolumeError(
            f"BitLocker volume detected at offset {offset} (OEM ID -FVE-FS-); "
            "BitLocker unlock is unsupported in v1"
        )
    if _is_ntfs_boot(boot):
        return "ntfs", True, None

    # Other known OEM strings.
    if oem.startswith(b"EXFAT"):
        return "exfat", False, _NOT_SUPPORTED
    if oem.startswith(b"FAT32"):
        return "fat32", False, _NOT_SUPPORTED
    if oem.startswith(b"FAT16") or oem.startswith(b"FAT12") or oem.startswith(b"MSDOS"):
        return "fat", False, _NOT_SUPPORTED
    if oem.startswith(b"FAT"):
        return "fat", False, _NOT_SUPPORTED

    return "unknown", False, _NOT_SUPPORTED


def _media_size(stream: BinaryIO) -> int:
    if isinstance(stream, DiskImageStream):
        return int(stream.media_size)
    pos = stream.tell()
    stream.seek(0, io.SEEK_END)
    size = stream.tell()
    stream.seek(pos, io.SEEK_SET)
    return int(size)


def _read_at(stream: BinaryIO, offset: int, size: int) -> bytes:
    stream.seek(offset, io.SEEK_SET)
    data = stream.read(size)
    if data is None or len(data) < size:
        raise CorruptPartitionTableError(
            f"short read at offset {offset}: need {size} bytes, got "
            f"{0 if data is None else len(data)}"
        )
    return data


def _oem_name(sector: bytes) -> bytes:
    if len(sector) < 11:
        return b""
    return sector[3:11]


def _is_ntfs_boot(sector: bytes) -> bool:
    return len(sector) >= SECTOR and sector[3:11] == _NTFS_OEM and sector[510:512] == _MBR_SIGNATURE


def _has_mbr_signature(sector: bytes) -> bool:
    return len(sector) >= SECTOR and sector[510:512] == _MBR_SIGNATURE


def _has_gpt_protective_mbr(sector: bytes) -> bool:
    if not _has_mbr_signature(sector):
        return False
    # First primary entry type at offset 450.
    return sector[450] == 0xEE


def _mbr_has_entries(sector: bytes) -> bool:
    for slot in range(4):
        entry = sector[446 + slot * 16 : 446 + (slot + 1) * 16]
        if entry[4] != 0 and struct.unpack_from("<I", entry, 12)[0] != 0:
            return True
    return False


def _looks_like_gpt_header_lba1(stream: BinaryIO, media_size: int) -> bool:
    if media_size < 2 * SECTOR:
        return False
    try:
        header = _read_at(stream, SECTOR, 8)
    except CorruptPartitionTableError:
        return False
    return header == _GPT_SIGNATURE


def _uuid_from_gpt_bytes(data: bytes) -> uuid.UUID:
    """Decode a GPT GUID (mixed-endian) into a :class:`uuid.UUID`."""
    if len(data) != 16:
        raise CorruptPartitionTableError("GPT GUID must be 16 bytes")
    time_low, time_mid, time_hi = struct.unpack_from("<IHH", data, 0)
    rest = data[8:16]
    return uuid.UUID(bytes=struct.pack(">IHH", time_low, time_mid, time_hi) + rest)


def _uuid_to_gpt_bytes(value: uuid.UUID) -> bytes:
    """Encode a UUID in GPT mixed-endian form."""
    raw = value.bytes
    time_low, time_mid, time_hi = struct.unpack(">IHH", raw[:8])
    return struct.pack("<IHH", time_low, time_mid, time_hi) + raw[8:]


def build_synthetic_gpt_image(
    *,
    partition_sectors: int = 256,
    filesystem: str = "ntfs",
) -> bytes:
    """Build a tiny synthetic GPT disk image (headers + one partition).

    Used by unit tests. Public samples cover MBR; GPT is synthetic when no
    public GPT sample is available. ``filesystem`` is ``ntfs``, ``bitlocker``,
    or ``unknown``.
    """
    # Layout: LBA0 protective MBR, LBA1 GPT header, LBA2-33 entry array (32 LBAs),
    # LBA34+ partition data.
    first_usable = 34
    part_start = first_usable
    part_end = part_start + partition_sectors - 1
    last_usable = part_end
    backup_lba = part_end + 1  # minimal: header backup immediately after
    # Add room for backup header only (skip backup array for tiny fixture).
    total_sectors = backup_lba + 1
    media = bytearray(total_sectors * SECTOR)

    # Protective MBR.
    mbr = bytearray(SECTOR)
    mbr[446] = 0x00  # boot indicator
    mbr[450] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)  # start LBA
    struct.pack_into("<I", mbr, 446 + 12, min(0xFFFFFFFF, total_sectors - 1))
    mbr[510:512] = _MBR_SIGNATURE
    media[0:SECTOR] = mbr

    # Partition entry array at LBA 2 (128 entries × 128 bytes = 16 KiB = 32 LBAs).
    num_entries = 128
    entry_size = _GPT_ENTRY_SIZE
    array = bytearray(num_entries * entry_size)
    type_guid = _GUID_BASIC_DATA
    unique = uuid.UUID("11111111-2222-3333-4444-555555555555")
    entry = bytearray(entry_size)
    entry[0:16] = _uuid_to_gpt_bytes(type_guid)
    entry[16:32] = _uuid_to_gpt_bytes(unique)
    struct.pack_into("<Q", entry, 32, part_start)
    struct.pack_into("<Q", entry, 40, part_end)
    name = "CONTOSO\x00".encode("utf-16-le")
    entry[56 : 56 + len(name)] = name
    array[0:entry_size] = entry
    array_crc = zlib.crc32(array) & 0xFFFFFFFF
    array_offset = 2 * SECTOR
    media[array_offset : array_offset + len(array)] = array

    # GPT header at LBA 1.
    disk_guid = uuid.UUID("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    header = bytearray(SECTOR)
    header[0:8] = _GPT_SIGNATURE
    struct.pack_into("<I", header, 8, 0x00010000)  # revision
    struct.pack_into("<I", header, 12, _GPT_HEADER_SIZE)
    # CRC placeholder at 16
    struct.pack_into("<Q", header, 24, 1)  # current LBA
    struct.pack_into("<Q", header, 32, backup_lba)
    struct.pack_into("<Q", header, 40, first_usable)
    struct.pack_into("<Q", header, 48, last_usable)
    header[56:72] = _uuid_to_gpt_bytes(disk_guid)
    struct.pack_into("<Q", header, 72, 2)  # partition entry LBA
    struct.pack_into("<I", header, 80, num_entries)
    struct.pack_into("<I", header, 84, entry_size)
    struct.pack_into("<I", header, 88, array_crc)
    header_crc = zlib.crc32(header[:_GPT_HEADER_SIZE]) & 0xFFFFFFFF
    struct.pack_into("<I", header, 16, header_crc)
    media[SECTOR : 2 * SECTOR] = header

    # Minimal volume boot sector inside the partition.
    boot = bytearray(SECTOR)
    if filesystem == "ntfs":
        boot[0:3] = b"\xeb\x52\x90"
        boot[3:11] = _NTFS_OEM
        boot[510:512] = _MBR_SIGNATURE
    elif filesystem == "bitlocker":
        boot[0:3] = b"\xeb\x58\x90"
        boot[3:11] = _BITLOCKER_OEM
        boot[510:512] = _MBR_SIGNATURE
    else:
        boot[0:3] = b"\xeb\x00\x90"
        boot[3:11] = b"UNKNOWN\x00"
        boot[510:512] = _MBR_SIGNATURE
    part_off = part_start * SECTOR
    media[part_off : part_off + SECTOR] = boot

    # Backup GPT header (CRC covers current_lba = backup_lba).
    backup = bytearray(header)
    struct.pack_into("<Q", backup, 24, backup_lba)
    struct.pack_into("<Q", backup, 32, 1)  # alternate = primary
    struct.pack_into("<I", backup, 16, 0)
    backup_crc = zlib.crc32(backup[:_GPT_HEADER_SIZE]) & 0xFFFFFFFF
    struct.pack_into("<I", backup, 16, backup_crc)
    media[backup_lba * SECTOR : (backup_lba + 1) * SECTOR] = backup

    return bytes(media)


def build_synthetic_bitlocker_boot_sector() -> bytes:
    """Header-only BitLocker boot sector for routing_golden / unit tests."""
    sector = bytearray(SECTOR)
    sector[0:3] = b"\xeb\x58\x90"
    sector[3:11] = _BITLOCKER_OEM
    sector[510:512] = _MBR_SIGNATURE
    return bytes(sector)


def build_synthetic_bare_ntfs_image(*, sector_count: int = 8) -> bytes:
    """Minimal bare NTFS volume (boot OEM only) for unit tests without mkntfs."""
    if sector_count < 1:
        raise ValueError("sector_count must be >= 1")
    media = bytearray(sector_count * SECTOR)
    media[0:3] = b"\xeb\x52\x90"
    media[3:11] = _NTFS_OEM
    media[510:512] = _MBR_SIGNATURE
    return bytes(media)


def build_corrupt_gpt_header_image() -> bytes:
    """Protective MBR + corrupt GPT header (bad signature) for error tests."""
    media = bytearray(2 * SECTOR)
    mbr = bytearray(SECTOR)
    mbr[450] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, 1)
    mbr[510:512] = _MBR_SIGNATURE
    media[0:SECTOR] = mbr
    media[SECTOR : SECTOR + 8] = b"BAD PART"  # not EFI PART
    return bytes(media)
