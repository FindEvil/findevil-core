"""Discover inner disk images inside a Veeam machine folder by content (#523)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, BinaryIO

if TYPE_CHECKING:
    from dissect.archive.vbk import DirItem


class InnerDiskKind(str, Enum):
    RAW = "raw_disk"
    VHDX = "vhdx"
    VMDK = "vmdk"


@dataclass(frozen=True)
class InnerDiskCandidate:
    kind: InnerDiskKind
    size: int
    stream: BinaryIO
    disk_index: int
    """0-based index among discovered disks in the machine folder."""
    inner_path: str
    """Relative path inside the VBK (machine folder / inner file). Tenant provenance only."""


@dataclass(frozen=True)
class DiskDiscoveryResult:
    supported: tuple[InnerDiskCandidate, ...]
    unsupported_inner_file_count: int


_VHDX_MAGIC = b"vhdxfile"
_VMDK_SPARSE_MAGIC = b"KDMV"
_VMDK_DESCRIPTOR_MAGIC = b"# Disk DescriptorFile"


def _has_mbr_signature(sector: bytes) -> bool:
    return len(sector) >= 512 and sector[510:512] == b"\x55\xaa"


def _has_gpt_protective_mbr(sector: bytes) -> bool:
    return _has_mbr_signature(sector) and len(sector) >= 451 and sector[450] == 0xEE


def _has_ntfs_boot_sector(sector: bytes) -> bool:
    return len(sector) >= 512 and sector[3:11] == b"NTFS    " and sector[510:512] == b"\x55\xaa"


def _has_ext_superblock(header: bytes) -> bool:
    # ext2/3/4 primary superblock at byte 1024; magic 0xEF53 at offset 0x38 within it.
    return len(header) >= 1082 and header[1080:1082] == b"\x53\xef"


def _classify_disk_header(header: bytes) -> InnerDiskKind | None:
    if header.startswith(_VHDX_MAGIC):
        return InnerDiskKind.VHDX
    if header.startswith(_VMDK_SPARSE_MAGIC) or header.lstrip().startswith(_VMDK_DESCRIPTOR_MAGIC):
        return InnerDiskKind.VMDK
    if (
        _has_ntfs_boot_sector(header)
        or _has_gpt_protective_mbr(header)
        or _has_mbr_signature(header)
        or _has_ext_superblock(header)
    ):
        return InnerDiskKind.RAW
    return None


def _dir_item_name(item: "DirItem") -> str | None:
    name = getattr(item, "name", None)
    if name is None:
        return None
    text = str(name).strip()
    return text or None


def discover_inner_disks(machine_folder: "DirItem") -> DiskDiscoveryResult:
    """Find inner disks by content signature inside one machine folder."""
    if not machine_folder.is_dir():
        return DiskDiscoveryResult(supported=(), unsupported_inner_file_count=0)

    machine_name = _dir_item_name(machine_folder) or "machine"
    supported: list[InnerDiskCandidate] = []
    unsupported = 0
    disk_index = 0
    for child in machine_folder.iterdir():
        if not child.is_file():
            continue
        stream = child.open()
        header = stream.read(2048)
        stream.seek(0)
        kind = _classify_disk_header(header)
        if kind is None:
            unsupported += 1
            continue
        child_name = _dir_item_name(child) or f"disk_{disk_index}"
        inner_path = f"{machine_name}/{child_name}"
        supported.append(
            InnerDiskCandidate(
                kind=kind,
                size=int(child.size),
                stream=stream,
                disk_index=disk_index,
                inner_path=inner_path,
            )
        )
        disk_index += 1
    return DiskDiscoveryResult(
        supported=tuple(supported),
        unsupported_inner_file_count=unsupported,
    )
