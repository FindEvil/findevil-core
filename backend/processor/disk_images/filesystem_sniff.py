"""Boot-sector / superblock file system sniff for metadata (#541 / Spec v2)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class FilesystemSniff:
    filesystem: str
    display_name: str
    volume_label: Optional[str] = None
    volume_serial: Optional[str] = None


def sniff_filesystem_at_offset(boot: bytes) -> FilesystemSniff:
    """Classify a 512+ byte sector read from a partition start (read-only)."""
    if len(boot) < 512:
        return FilesystemSniff("unknown", "unknown")

    oem = boot[3:11]

    if oem == b"-FVE-FS-":
        return FilesystemSniff("bitlocker", "BitLocker (encrypted)")
    if oem == b"NTFS    " and boot[510:512] == b"\x55\xaa":
        serial = struct.unpack_from("<I", boot, 0x48)[0]
        return FilesystemSniff(
            "ntfs",
            "NTFS",
            volume_serial=f"{serial:08X}",
        )
    if oem.startswith(b"EXFAT"):
        # exFAT volume label is not stored in the legacy BPB label offset.
        return FilesystemSniff("exfat", "exFAT")
    if oem.startswith(b"FAT32"):
        return FilesystemSniff("fat32", "FAT32", _fat_label(boot, label_offset=0x47))
    if oem.startswith(b"FAT16") or oem.startswith(b"FAT12") or oem.startswith(b"MSDOS"):
        if oem.startswith(b"FAT12"):
            return FilesystemSniff("fat12", "FAT12", _fat_label(boot))
        return FilesystemSniff("fat16", "FAT16", _fat_label(boot))
    if oem.startswith(b"FAT"):
        return FilesystemSniff("fat", "FAT", _fat_label(boot))

    # ext2/3/4 superblock at offset 1024 within a partition (file at offset 0 may be boot sector).
    if len(boot) >= 1088:
        magic = struct.unpack_from("<H", boot, 1024 + 0x38)[0]
        if magic == 0xEF53:
            label = (
                boot[1024 + 0x78 : 1024 + 0x88].rstrip(b"\x00").decode("ascii", errors="replace")
            )
            label = label.strip() or None
            return FilesystemSniff("ext4", "ext4", volume_label=label)

    if boot[0:4] == b"XFSB":
        label = (
            boot[0x6C : 0x6C + 12].rstrip(b"\x00").decode("ascii", errors="replace").strip() or None
        )
        return FilesystemSniff("xfs", "XFS", volume_label=label)

    # Camera and legacy volumes (e.g. Canon ``PwrShot ``) use OEM IDs outside FAT* / MSDOS.
    fat_bpb = _sniff_fat_bpb(boot[:512])
    if fat_bpb is not None:
        return fat_bpb

    # APFS / ReFS stubs (magic-only for metadata listing; never mounted).
    if len(boot) >= 32 and boot[0:4] == b"NXSB":
        return FilesystemSniff("apfs", "APFS (stub)")
    if len(boot) >= 12 and boot[0:8] == b"ReFS    ":
        return FilesystemSniff("refs", "ReFS (stub)")

    return FilesystemSniff("unknown", "unknown")


def _sniff_fat_bpb(sector: bytes) -> Optional[FilesystemSniff]:
    """Recognize FAT12/16/32 from a valid BIOS Parameter Block when OEM text is nonstandard."""
    if len(sector) < 512 or sector[510:512] != b"\x55\xaa":
        return None

    bps = struct.unpack_from("<H", sector, 11)[0]
    if bps not in (512, 1024, 2048, 4096):
        return None

    spc = sector[13]
    if spc == 0 or spc & (spc - 1) != 0 or spc > 128:
        return None

    reserved = struct.unpack_from("<H", sector, 14)[0]
    if reserved == 0:
        return None

    num_fats = sector[16]
    if num_fats not in (1, 2):
        return None

    root_entries = struct.unpack_from("<H", sector, 17)[0]
    fat16_size = struct.unpack_from("<H", sector, 22)[0]
    fat32_size = struct.unpack_from("<I", sector, 36)[0]
    label = _fat_label(sector)

    if root_entries == 0 and fat16_size == 0 and fat32_size > 0:
        return FilesystemSniff("fat32", "FAT32", _fat_label(sector, label_offset=0x47))

    if root_entries > 0 and fat16_size > 0:
        total16 = struct.unpack_from("<H", sector, 19)[0]
        total32 = struct.unpack_from("<I", sector, 32)[0]
        total = total32 if total32 else total16
        if total == 0:
            return FilesystemSniff("fat16", "FAT16", label)
        root_sectors = (root_entries * 32 + bps - 1) // bps
        data_sectors = total - reserved - num_fats * fat16_size - root_sectors
        if data_sectors <= 0:
            return FilesystemSniff("fat16", "FAT16", label)
        clusters = data_sectors // spc
        if clusters < 4085:
            return FilesystemSniff("fat12", "FAT12", label)
        if clusters < 65525:
            return FilesystemSniff("fat16", "FAT16", label)
        return FilesystemSniff("fat32", "FAT32", _fat_label(sector, label_offset=0x47))

    return None


def _fat_label(boot: bytes, *, label_offset: int = 0x2B) -> Optional[str]:
    end = label_offset + 11
    if len(boot) < end:
        return None
    raw = boot[label_offset:end]
    try:
        label = raw.decode("ascii", errors="replace").strip()
    except Exception:
        return None
    return label or None
