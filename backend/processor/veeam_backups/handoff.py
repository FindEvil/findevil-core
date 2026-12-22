"""Hand off inner VBK disks to #503 readers with provenance (#524)."""

from __future__ import annotations

import hashlib
import json
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Optional, Union

from processor.disk_images import open_disk_image
from processor.disk_images.constants import (
    ERROR_CORRUPT,
    ERROR_NO_LISTING,
    ERROR_NO_NTFS,
)
from processor.disk_images.constants import ERROR_MESSAGES as DISK_ERROR_MESSAGES
from processor.disk_images.errors import (
    CorruptPartitionTableError,
    DiskImageError,
    MftExtractError,
    UnsupportedImageError,
)
from processor.disk_images.listing import ImageListingResult, ListingRow, extract_and_list_image

LISTING_JSONL_NAME = "listing.jsonl"
from processor.veeam_backups.container import open_veeam_backup
from processor.veeam_backups.disk_discovery import InnerDiskKind
from processor.veeam_backups.errors import ERROR_MESSAGES as VEEAM_ERROR_MESSAGES
from processor.veeam_backups.errors import VeeamBackupError
from processor.veeam_backups.metadata import machine_display_name

PathLike = Union[str, Path]


@dataclass(frozen=True)
class VbkProvenance:
    file_name: str
    size_bytes: int
    sha256: str
    format_version: int
    metadata_checksum_verified: bool
    machine_name: Optional[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_name": self.file_name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "format_version": self.format_version,
            "metadata_checksum_verified": self.metadata_checksum_verified,
            "machine_name": self.machine_name,
        }


@dataclass(frozen=True)
class InnerDiskMftProvenance:
    inner_path: str
    disk_stream_sha256: str
    partition_index: int
    partition_offset: int
    disk_index: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "inner_path": self.inner_path,
            "disk_stream_sha256": self.disk_stream_sha256,
            "partition_index": self.partition_index,
            "partition_offset": self.partition_offset,
            "disk_index": self.disk_index,
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_binary_io(stream: BinaryIO, *, size: int) -> str:
    """Hash the first ``size`` bytes of a seekable stream."""
    pos = stream.tell()
    stream.seek(0)
    digest = hashlib.sha256()
    remaining = int(size)
    while remaining > 0:
        chunk = stream.read(min(1024 * 1024, remaining))
        if not chunk:
            break
        digest.update(chunk)
        remaining -= len(chunk)
    stream.seek(pos)
    return digest.hexdigest()


def _write_listing_jsonl(path: Path, rows: tuple[ListingRow, ...]) -> Path:
    """Write listing rows as JSONL without importing Django-backed store."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row.as_dict(), separators=(",", ":"), default=str))
            fh.write("\n")
    return path


def _disk_format_name(kind: InnerDiskKind) -> str:
    if kind == InnerDiskKind.RAW:
        return "raw"
    return kind.value


def _listing_row_dicts(listing: ImageListingResult) -> list[dict[str, Any]]:
    return [row.as_dict() for row in listing.rows]


def _map_disk_error(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, CorruptPartitionTableError):
        return ERROR_NO_NTFS, DISK_ERROR_MESSAGES[ERROR_NO_NTFS]
    if isinstance(exc, UnsupportedImageError):
        message = str(exc).lower()
        if "bitlocker" in message or "fve" in message:
            return ERROR_CORRUPT, DISK_ERROR_MESSAGES[ERROR_CORRUPT]
        return ERROR_CORRUPT, DISK_ERROR_MESSAGES[ERROR_CORRUPT]
    if isinstance(exc, MftExtractError):
        text = str(exc).lower()
        if "no ntfs" in text:
            return ERROR_NO_NTFS, DISK_ERROR_MESSAGES[ERROR_NO_NTFS]
        if "no file listing" in text:
            return ERROR_NO_LISTING, DISK_ERROR_MESSAGES[ERROR_NO_LISTING]
        return ERROR_NO_LISTING, DISK_ERROR_MESSAGES[ERROR_NO_LISTING]
    if isinstance(exc, DiskImageError):
        text = str(exc).lower()
        if "no ntfs" in text:
            return ERROR_NO_NTFS, DISK_ERROR_MESSAGES[ERROR_NO_NTFS]
        return ERROR_CORRUPT, DISK_ERROR_MESSAGES[ERROR_CORRUPT]
    return ERROR_CORRUPT, DISK_ERROR_MESSAGES[ERROR_CORRUPT]


def extract_veeam_handoff_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Open a VBK, list NTFS files via #503, return structured JSON for ingest (#524)."""
    try:
        return _extract_veeam_handoff_payload(payload)
    except Exception as exc:  # noqa: BLE001 — boundary to parent worker
        code, message = _map_disk_error(exc)
        return {
            "ok": False,
            "error_code": code,
            "error_message": message,
            "error_detail": str(exc),
            "error_type": type(exc).__name__,
            "traceback": traceback.format_exc(limit=5),
        }


def _extract_veeam_handoff_payload(payload: dict[str, Any]) -> dict[str, Any]:
    vbk_path = Path(payload["vbk_path"])
    scratch_root = Path(payload["scratch_root"])
    image_id = str(payload["image_id"])
    organization = payload.get("organization")
    system = payload.get("system")
    uploaded_name = str(payload.get("uploaded_name") or vbk_path.name)
    verify = bool(payload.get("verify", True))

    if not vbk_path.is_file():
        return {
            "ok": False,
            "error_code": ERROR_CORRUPT,
            "error_message": VEEAM_ERROR_MESSAGES["corrupt"],
            "error_detail": "vbk_path is not a file",
        }

    size_bytes = vbk_path.stat().st_size
    uploaded_sha256 = payload.get("uploaded_sha256") or _sha256_file(vbk_path)

    with vbk_path.open("rb") as fh:
        try:
            opened = open_veeam_backup(fh, file_name=uploaded_name, verify=verify)
        except VeeamBackupError as exc:
            return {
                "ok": False,
                "error_code": exc.code,
                "error_message": str(exc),
            }

        machine_folder = next(opened.vbk.root.iterdir())
        machine_name = machine_display_name(machine_folder)
        vbk_prov = VbkProvenance(
            file_name=uploaded_name,
            size_bytes=size_bytes,
            sha256=uploaded_sha256,
            format_version=opened.format_version,
            metadata_checksum_verified=verify,
            machine_name=machine_name,
        )

        # v1: one listing pass per inner disk; public test13 has exactly one.
        last_listing: ImageListingResult | None = None
        mft_provenance: list[InnerDiskMftProvenance] = []

        for disk in opened.disks:
            disk_sha = _sha256_binary_io(disk.stream, size=disk.size)
            fmt = _disk_format_name(disk.kind)
            media = open_disk_image(disk.stream, format=fmt)
            try:
                listing = extract_and_list_image(
                    media,
                    scratch_root,
                    image_id=image_id,
                    organization=organization,
                    system=system,
                )
            finally:
                media.close()
            last_listing = listing
            for extracted in listing.extracted:
                mft_provenance.append(
                    InnerDiskMftProvenance(
                        inner_path=disk.inner_path,
                        disk_stream_sha256=disk_sha,
                        partition_index=extracted.partition_index,
                        partition_offset=extracted.offset,
                        disk_index=disk.disk_index,
                    )
                )

    if last_listing is None:
        return {
            "ok": False,
            "error_code": ERROR_NO_LISTING,
            "error_message": DISK_ERROR_MESSAGES[ERROR_NO_LISTING],
            "vbk_provenance": vbk_prov.to_dict(),
        }

    if not last_listing.rows and not last_listing.extracted:
        only_skipped = bool(last_listing.notes) and all(
            "not supported in v1" in note for note in last_listing.notes
        )
        code = ERROR_NO_NTFS if only_skipped else ERROR_NO_LISTING
        return {
            "ok": False,
            "error_code": code,
            "error_message": DISK_ERROR_MESSAGES[code],
            "notes": list(last_listing.notes),
            "vbk_provenance": vbk_prov.to_dict(),
            "mft_provenance": [p.to_dict() for p in mft_provenance],
        }

    listing_path = scratch_root / LISTING_JSONL_NAME
    _write_listing_jsonl(listing_path, last_listing.rows)

    return {
        "ok": True,
        "vbk_provenance": vbk_prov.to_dict(),
        "mft_provenance": [p.to_dict() for p in mft_provenance],
        "notes": list(last_listing.notes),
        "listing_row_count": len(last_listing.rows),
        "listing_path": str(listing_path),
        "listing_rows": _listing_row_dicts(last_listing),
        "extracted": [
            {
                "partition_index": item.partition_index,
                "offset": item.offset,
                "path": str(item.path),
                "size": item.size,
                "provenance_path": str(item.provenance_path),
            }
            for item in last_listing.extracted
        ],
        "uploaded_sha256": uploaded_sha256,
        "uploaded_sha256_after": _sha256_file(vbk_path),
    }
