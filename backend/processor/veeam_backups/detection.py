"""Content-based VBK storage-header detection (#523)."""

from __future__ import annotations

from dataclasses import dataclass

from dissect.archive.c_vbk import c_vbk

from processor.veeam_backups.constants import ALLOWED_FORMAT_VERSIONS


@dataclass(frozen=True)
class StorageHeaderInfo:
    format_version: int
    digest_type: str


def parse_storage_header(header: bytes) -> StorageHeaderInfo | None:
    """Parse a VBK storage header when magic fields match; else ``None``."""
    if len(header) < len(c_vbk.StorageHeader):
        return None
    try:
        storage = c_vbk.StorageHeader(header[: len(c_vbk.StorageHeader)])
    except Exception:
        return None
    if int(storage.Initialized) != 1:
        return None
    digest_len = int(storage.DigestTypeLength)
    if digest_len <= 0 or digest_len > 251:
        return None
    digest = storage.DigestType[:digest_len].decode("ascii", errors="ignore").lower()
    if digest != "md5":
        return None
    return StorageHeaderInfo(
        format_version=int(storage.FormatVersion),
        digest_type=digest,
    )


def storage_header_looks_like_vbk(header: bytes) -> bool:
    """True when header matches an allowed VBK format version (routing helper)."""
    info = parse_storage_header(header)
    return info is not None and info.format_version in ALLOWED_FORMAT_VERSIONS


def is_allowed_format_version(version: int) -> bool:
    return version in ALLOWED_FORMAT_VERSIONS


def increment_extension_name(file_name: str) -> bool:
    lower = file_name.lower()
    return lower.endswith(".vib") or lower.endswith(".vrb")
