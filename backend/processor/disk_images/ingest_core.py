"""In-process disk-image extract payload (runs inside the subprocess).

Returns a JSON-serializable dict. Never imports Django models that need a DB
write — the parent worker persists ProcessedFile rows.
"""

from __future__ import annotations

import hashlib
import traceback
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from processor.disk_images import open_disk_image
from processor.disk_images.constants import (
    ERROR_BITLOCKER,
    ERROR_CORRUPT,
    ERROR_MESSAGES,
    ERROR_MISSING_PIECE,
    ERROR_NO_LISTING,
    ERROR_NO_NTFS,
    ERROR_UNSUPPORTED,
)
from processor.disk_images.errors import (
    BitLockerVolumeError,
    CorruptPartitionTableError,
    DiskImageError,
    MissingPieceError,
    UnsupportedImageError,
)
from processor.disk_images.listing import extract_and_list_image
from processor.disk_images.store import LISTING_JSONL_NAME, write_listing_jsonl

PathLike = Union[str, Path]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _combined_sha256(paths: Sequence[Path]) -> tuple[str, list[str]]:
    """SHA-256 of uploaded piece bytes in order, plus per-piece digests."""
    piece_hashes: list[str] = []
    combined = hashlib.sha256()
    for path in paths:
        piece_hasher = hashlib.sha256()
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                piece_hasher.update(chunk)
                combined.update(chunk)
        piece_hashes.append(piece_hasher.hexdigest())
    return combined.hexdigest(), piece_hashes


def _ewf_hash_info(primary: Path) -> tuple[Optional[dict[str, str]], Optional[bool]]:
    """Return (stored_hashes, verified) when pyewf exposes them; else (None, None)."""
    try:
        import pyewf
    except ImportError:
        return None, None
    try:
        names = list(pyewf.glob(str(primary)))
        handle = pyewf.handle()
        handle.open(names)
    except Exception:
        return None, None
    try:
        stored: dict[str, str] = {}
        for name in ("MD5", "SHA1", "SHA256"):
            getter = getattr(handle, f"get_hash_value_{name.lower()}", None)
            if callable(getter):
                try:
                    value = getter()
                except Exception:
                    value = None
                if value:
                    stored[name.lower()] = (
                        value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
                    )
        verified = None
        verify = getattr(handle, "get_hash_value_verification", None)
        if callable(verify):
            try:
                verified = bool(verify())
            except Exception:
                verified = None
        return (stored or None), verified
    finally:
        try:
            handle.close()
        except Exception:
            pass


def _map_exception(exc: BaseException) -> dict[str, Any]:
    if isinstance(exc, BitLockerVolumeError):
        code = ERROR_BITLOCKER
    elif isinstance(exc, MissingPieceError):
        code = ERROR_MISSING_PIECE
    elif isinstance(exc, UnsupportedImageError):
        message = str(exc).lower()
        code = ERROR_BITLOCKER if "bitlocker" in message or "fve" in message else ERROR_UNSUPPORTED
    elif isinstance(exc, CorruptPartitionTableError):
        code = ERROR_CORRUPT
    elif isinstance(exc, DiskImageError):
        text = str(exc).lower()
        if "no file listing" in text:
            code = ERROR_NO_LISTING
        elif "no ntfs" in text:
            code = ERROR_NO_NTFS
        elif "missing" in text:
            code = ERROR_MISSING_PIECE
        elif "corrupt" in text or "unreadable" in text:
            code = ERROR_CORRUPT
        else:
            code = ERROR_CORRUPT
    else:
        code = ERROR_CORRUPT
    return {
        "ok": False,
        "error_code": code,
        "error_message": ERROR_MESSAGES.get(code, str(exc)),
        "error_detail": str(exc),
        "error_type": type(exc).__name__,
    }


def extract_image_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Open image, extract ``$MFT`` / listing, return structured result."""
    try:
        return _extract_image_payload(payload)
    except Exception as exc:  # noqa: BLE001 — boundary to parent worker
        result = _map_exception(exc)
        result["traceback"] = traceback.format_exc(limit=5)
        return result


def _extract_image_payload(payload: dict[str, Any]) -> dict[str, Any]:
    piece_paths = [Path(p) for p in payload["piece_paths"]]
    primary = Path(payload["primary_path"])
    scratch_root = Path(payload["scratch_root"])
    image_id = str(payload["image_id"])
    organization = payload.get("organization")
    system = payload.get("system")
    fmt = payload.get("format")

    if not piece_paths:
        raise MissingPieceError("no image pieces provided")
    for path in piece_paths:
        if not path.is_file():
            raise MissingPieceError(f"missing image piece: {path}")

    image_sha256, piece_sha256s = _combined_sha256(piece_paths)
    image_size = sum(p.stat().st_size for p in piece_paths)
    image_name = primary.name

    ewf_stored = None
    ewf_verified = None
    if (fmt or "").lower() in {"ewf", "e01"} or primary.suffix.lower() in {
        ".e01",
        ".ex01",
        ".s01",
    }:
        ewf_stored, ewf_verified = _ewf_hash_info(primary)

    source: Any
    if len(piece_paths) == 1:
        source = piece_paths[0]
    else:
        source = piece_paths

    stream = open_disk_image(source, format=fmt)
    try:
        listing = extract_and_list_image(
            stream,
            scratch_root,
            image_id=image_id,
            organization=organization,
            system=system,
        )
    finally:
        stream.close()

    ntfs_extracted = list(listing.extracted)
    if not ntfs_extracted and not listing.rows:
        # Opened successfully but produced nothing useful.
        only_skipped = bool(listing.notes) and all(
            "not supported in v1" in n for n in listing.notes
        )
        code = ERROR_NO_NTFS if only_skipped else ERROR_NO_LISTING
        return {
            "ok": False,
            "error_code": code,
            "error_message": ERROR_MESSAGES[code],
            "notes": list(listing.notes),
            "image_name": image_name,
            "image_size_bytes": image_size,
            "image_sha256": image_sha256,
            "piece_sha256s": piece_sha256s,
        }

    listing_path = scratch_root / LISTING_JSONL_NAME
    write_listing_jsonl(listing_path, listing.rows)

    return {
        "ok": True,
        "image_name": image_name,
        "image_size_bytes": image_size,
        "image_sha256": image_sha256,
        "piece_sha256s": piece_sha256s,
        "ewf_stored_hashes": ewf_stored,
        "ewf_hashes_verified": ewf_verified,
        "notes": list(listing.notes),
        "listing_row_count": len(listing.rows),
        "listing_path": str(listing_path),
        "extracted": [
            {
                "partition_index": item.partition_index,
                "offset": item.offset,
                "path": str(item.path),
                "size": item.size,
                "provenance_path": str(item.provenance_path),
            }
            for item in ntfs_extracted
        ],
        # SHA-256 of each piece after extraction (must match pre-hash).
        "piece_sha256s_after": [_sha256_file(p) for p in piece_paths],
    }
