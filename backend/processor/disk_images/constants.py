"""Constants for disk-image ingest wiring (#512 / Spec v3.1)."""

from __future__ import annotations

# Default maximum reconstructed / uploaded image size (Ryan: 200 GB).
DEFAULT_DISK_IMAGE_MAX_BYTES = 200 * 1024**3

# Subprocess isolation defaults for extracting_image.
DEFAULT_DISK_IMAGE_SUBPROCESS_TIMEOUT_SECONDS = 30 * 60
# 0 = no RLIMIT_AS cap (tests / small workers); set in prod via env.
DEFAULT_DISK_IMAGE_SUBPROCESS_RLIMIT_KB = 0

# Per-System extract lock (not the global offline unzip lock).
DISK_IMAGE_LOCK_KEY_PREFIX = "disk_image_extract_lock:"
DEFAULT_DISK_IMAGE_LOCK_TTL_SECONDS = 2 * 60 * 60
DISK_IMAGE_LOCK_HEARTBEAT_SECONDS = 30

# Stable error codes persisted on System.ingest_progress / CompressedFile.
ERROR_BITLOCKER = "bitlocker"
ERROR_CORRUPT = "corrupt"
ERROR_MISSING_PIECE = "missing_piece"
ERROR_UNSUPPORTED = "unsupported"
ERROR_NO_NTFS = "no_ntfs"
ERROR_TOO_LARGE = "too_large"
ERROR_QUOTA_EXCEEDED = "quota_exceeded"
ERROR_NOT_ENOUGH_SCRATCH = "not_enough_scratch"
ERROR_NO_LISTING = "no_listing"
ERROR_TIMEOUT = "timeout"
ERROR_WORKER = "worker_crash"

ERROR_MESSAGES = {
    ERROR_BITLOCKER: "BitLocker-encrypted volume detected; unlock is not supported in v1",
    ERROR_CORRUPT: "Disk image container is corrupt or unreadable",
    ERROR_MISSING_PIECE: "A required image piece is missing (E01 segment, split raw, or VMDK extent)",
    ERROR_UNSUPPORTED: "Unsupported disk image (including snapshots or differencing disks)",
    ERROR_NO_NTFS: "No NTFS partition found in the disk image",
    ERROR_TOO_LARGE: "Disk image exceeds the configured maximum size",
    ERROR_QUOTA_EXCEEDED: "Organization storage quota would be exceeded by this disk image",
    ERROR_NOT_ENOUGH_SCRATCH: "Not enough free scratch space for the image and extracted $MFT",
    ERROR_NO_LISTING: "Image opened, no file listing produced",
    ERROR_TIMEOUT: "Disk image extraction timed out before completion",
    ERROR_WORKER: "Disk image extraction worker crashed or was killed",
}

DISK_IMAGE_DETECTED_TYPES = frozenset(
    {
        "ewf",
        "vhd",
        "vhdx",
        "vmdk",
        "raw_disk_image",
    }
)

DISK_IMAGE_EXTENSIONS = (
    ".e01",
    ".ex01",
    ".s01",
    ".l01",
    ".lx01",
    ".dd",
    ".raw",
    ".img",
    ".001",
    ".vhd",
    ".vhdx",
    ".vmdk",
)
