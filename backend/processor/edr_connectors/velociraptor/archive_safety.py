"""Refuse zip-slip / zip-bomb archives in Velociraptor imports (AC 32)."""

from __future__ import annotations

import gzip
import io
import os
import tarfile
import zipfile
from typing import BinaryIO

from django.conf import settings

from .paths import UnsafePathError, normalize_upload_path

DEFAULT_MAX_ARCHIVE_ENTRIES = 200_000
DEFAULT_MAX_EXPANSION_RATIO = 100


class UnsafeArchiveError(ValueError):
    """Archive members are unsafe (slip, symlink, bomb)."""


def _max_entries() -> int:
    return int(getattr(settings, "VELOCIRAPTOR_MAX_ARCHIVE_ENTRIES", DEFAULT_MAX_ARCHIVE_ENTRIES))


def _max_ratio() -> int:
    return int(
        getattr(
            settings,
            "VELOCIRAPTOR_MAX_ZIP_EXPANSION_RATIO",
            DEFAULT_MAX_EXPANSION_RATIO,
        )
    )


def _assert_member_name(name: str) -> None:
    try:
        normalize_upload_path(name)
    except UnsafePathError as exc:
        raise UnsafeArchiveError(f"Unsafe archive member path: {name}") from exc
    if name.endswith("/") or name.endswith("\\"):
        return
    # Absolute / drive after normalization already covered; reject NUL leftovers.
    if "\x00" in name:
        raise UnsafeArchiveError(f"Unsafe archive member path: {name}")


def inspect_zip_bytes(data: bytes) -> None:
    """Validate zip members without extracting."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        inspect_zip_file(archive)


def inspect_zip_file(archive: zipfile.ZipFile) -> None:
    members = archive.infolist()
    max_entries = _max_entries()
    if len(members) > max_entries:
        raise UnsafeArchiveError(
            f"Archive has too many entries (limit {max_entries:,}). An admin can raise the limit."
        )
    compressed_total = 0
    uncompressed_total = 0
    for info in members:
        name = info.filename or ""
        _assert_member_name(name)
        if info.is_dir():
            continue
        # ZipInfo doesn't expose symlink type on all Python versions; extra field 0xA1.
        if (info.external_attr >> 16) & 0o170000 == 0o120000:
            raise UnsafeArchiveError(f"Archive symlink members are not allowed: {name}")
        compressed_total += int(info.compress_size or 0)
        uncompressed_total += int(info.file_size or 0)
    _assert_expansion(compressed_total, uncompressed_total)


def inspect_tar_bytes(data: bytes) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        inspect_tar_file(archive, archive_size=len(data))


def inspect_tar_file(archive: tarfile.TarFile, *, archive_size: int | None = None) -> None:
    members = archive.getmembers()
    max_entries = _max_entries()
    if len(members) > max_entries:
        raise UnsafeArchiveError(
            f"Archive has too many entries (limit {max_entries:,}). An admin can raise the limit."
        )
    uncompressed_total = 0
    for member in members:
        if member.issym() or member.islnk():
            raise UnsafeArchiveError(f"Archive symlink members are not allowed: {member.name}")
        _assert_member_name(member.name)
        if member.isfile():
            uncompressed_total += int(member.size or 0)
    # On-disk / on-wire size is the compressed denominator. Summing member
    # sizes would make every tar look like a 1x expansion.
    compressed_total = int(archive_size) if archive_size else 0
    _assert_expansion(max(compressed_total, 1), uncompressed_total)


def _gzip_header(path: str) -> bytes:
    """Read the first 512 decompressed bytes.

    Corrupt deflate data raises ``zlib.error`` and a cut-short stream raises
    ``EOFError``. Neither is an ``OSError`` on every failure, so both are
    turned into ``UnsafeArchiveError`` and fail only this file.
    """
    try:
        with gzip.open(path, "rb") as handle:
            return handle.read(512)
    except Exception as exc:
        raise UnsafeArchiveError("Archive could not be read.") from exc


def _gzip_is_tar(path: str) -> bool:
    """True for ustar gzip tars and for old-style tar.gz files with no ustar marker."""
    header = _gzip_header(path)
    if len(header) >= 262 and header[257:262] == b"ustar":
        return True
    try:
        return tarfile.is_tarfile(path)
    except Exception as exc:
        raise UnsafeArchiveError("Archive could not be read.") from exc


def inspect_archive_file(path: str) -> None:
    """Inspect a downloaded file if it looks like zip or tar; ignore other types.

    A readable gzip file that is not a tar (for example a collected ``.gz``
    log) is a plain file. A gzip stream that cannot be read, and an identified
    tar that cannot be read, are rejected.
    """
    if not path or not os.path.isfile(path):
        return
    size = os.path.getsize(path)
    if size < 4:
        return
    is_tar = False
    with open(path, "rb") as handle:
        magic = handle.read(8)
        if magic.startswith(b"PK"):
            handle.seek(0)
            with zipfile.ZipFile(handle) as archive:
                inspect_zip_file(archive)
            return
        if size >= 265:
            handle.seek(257)
            is_tar = handle.read(5) == b"ustar"
        if magic.startswith(b"\x1f\x8b") and not is_tar:
            is_tar = _gzip_is_tar(path)
    if not is_tar:
        return
    try:
        with tarfile.open(path, mode="r:*") as archive:
            inspect_tar_file(archive, archive_size=size)
    except tarfile.TarError as exc:
        raise UnsafeArchiveError("Archive could not be read.") from exc


def inspect_archive_stream(file_obj: BinaryIO) -> None:
    data = file_obj.read()
    if data.startswith(b"PK"):
        inspect_zip_bytes(data)
    elif len(data) >= 265 and data[257:262] == b"ustar":
        inspect_tar_bytes(data)


def _assert_expansion(compressed: int, uncompressed: int) -> None:
    ratio = _max_ratio()
    if compressed <= 0:
        compressed = 1
    if uncompressed > compressed * ratio:
        raise UnsafeArchiveError(
            f"Archive expansion exceeds {ratio}x (zip-bomb guard). An admin can raise the limit."
        )
