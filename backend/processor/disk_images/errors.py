"""Errors for read-only disk image readers, partitions, and $MFT listing."""

from __future__ import annotations


class DiskImageError(Exception):
    """Base class for disk image open/read failures."""


class MissingPieceError(DiskImageError):
    """A required E01 segment, raw split piece, or VMDK extent is missing."""


class UnsupportedImageError(DiskImageError):
    """Snapshots, differencing disks, encryption, or other v1 non-goals."""


class BitLockerVolumeError(UnsupportedImageError):
    """BitLocker / FVE volume detected; unlock is not supported in v1."""


class CorruptPartitionTableError(DiskImageError):
    """MBR/GPT/volume header is present but corrupt or inconsistent."""


class MftExtractError(DiskImageError):
    """$MFT could not be extracted from an NTFS partition."""


class MftTooLargeError(MftExtractError):
    """Claimed $MFT size exceeds the partition or configured extract cap."""
