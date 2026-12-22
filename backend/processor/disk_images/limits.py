"""Size, quota, and free-scratch gates for disk-image ingest (#512)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional, Union

from processor.disk_images.constants import (
    DEFAULT_DISK_IMAGE_MAX_BYTES,
    ERROR_MESSAGES,
    ERROR_NOT_ENOUGH_SCRATCH,
    ERROR_QUOTA_EXCEEDED,
    ERROR_TOO_LARGE,
)
from processor.disk_images.errors import DiskImageError
from processor.disk_images.listing import default_max_mft_bytes

PathLike = Union[str, Path]


class DiskImageLimitError(DiskImageError):
    """A configured size / quota / scratch limit refused the image."""

    def __init__(self, code: str, message: Optional[str] = None):
        self.code = code
        super().__init__(message or ERROR_MESSAGES.get(code, code))


def disk_image_max_bytes() -> int:
    """Configurable maximum image size (default 200 GiB)."""
    raw = None
    try:
        from django.conf import settings

        raw = getattr(settings, "DISK_IMAGE_MAX_BYTES", None)
    except Exception:
        raw = None
    if raw is None:
        env = os.environ.get("DISK_IMAGE_MAX_BYTES")
        raw = env if env not in (None, "") else DEFAULT_DISK_IMAGE_MAX_BYTES
    value = int(raw)
    if value <= 0:
        raise DiskImageLimitError(
            ERROR_TOO_LARGE,
            "DISK_IMAGE_MAX_BYTES must be a positive integer",
        )
    return value


def assert_image_within_max_size(size_bytes: int) -> None:
    limit = disk_image_max_bytes()
    if int(size_bytes) > limit:
        raise DiskImageLimitError(
            ERROR_TOO_LARGE,
            f"{ERROR_MESSAGES[ERROR_TOO_LARGE]} ({size_bytes} > {limit})",
        )


def assert_org_quota_for_image(organization, size_bytes: int) -> None:
    """Refuse when the image would exceed Organization.storage_limit_bytes.

    Upload paths already reserve quota; this re-checks at ingest so the
    disk-image error state is specific (``quota_exceeded``).
    """
    from processor.storage_backends.quota import QuotaExceededError, assert_quota

    try:
        assert_quota(organization, 0)
    except QuotaExceededError as exc:
        # Already at or over limit (edge case after concurrent uploads).
        raise DiskImageLimitError(ERROR_QUOTA_EXCEEDED) from exc

    # Image bytes were typically already counted at upload; only fail when the
    # recorded usage already exceeds the limit (cannot add more work).
    organization.refresh_from_db(fields=["storage_used_bytes", "storage_limit_bytes"])
    if organization.storage_used_bytes > organization.storage_limit_bytes:
        raise DiskImageLimitError(ERROR_QUOTA_EXCEEDED)
    # If size was not yet committed (legacy path), require headroom.
    if organization.storage_used_bytes + max(0, int(size_bytes)) > organization.storage_limit_bytes:
        # Prefer not double-counting when size_bytes already in used.
        if organization.storage_used_bytes < int(size_bytes):
            raise DiskImageLimitError(ERROR_QUOTA_EXCEEDED)


def free_scratch_bytes(scratch_root: PathLike) -> int:
    """Return free bytes on the filesystem that holds ``scratch_root``."""
    root = Path(scratch_root)
    root.mkdir(parents=True, exist_ok=True)
    usage = os.statvfs(root)
    return int(usage.f_bavail) * int(usage.f_frsize)


def required_scratch_bytes(image_size_bytes: int, *, max_mft_bytes: Optional[int] = None) -> int:
    """Scratch must fit the image download plus extracted ``$MFT`` headroom."""
    mft_cap = int(max_mft_bytes) if max_mft_bytes is not None else default_max_mft_bytes()
    return int(image_size_bytes) + max(mft_cap, 0)


def assert_scratch_capacity(
    scratch_root: PathLike,
    image_size_bytes: int,
    *,
    max_mft_bytes: Optional[int] = None,
    free_bytes: Optional[int] = None,
) -> None:
    """Refuse when free scratch < image size + ``$MFT`` extract cap."""
    needed = required_scratch_bytes(image_size_bytes, max_mft_bytes=max_mft_bytes)
    available = free_scratch_bytes(scratch_root) if free_bytes is None else int(free_bytes)
    if available < needed:
        raise DiskImageLimitError(
            ERROR_NOT_ENOUGH_SCRATCH,
            f"{ERROR_MESSAGES[ERROR_NOT_ENOUGH_SCRATCH]} (free={available}, required={needed})",
        )
