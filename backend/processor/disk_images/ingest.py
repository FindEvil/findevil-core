"""Disk-image ingest wiring: extracting_image phase, safety, MFT hand-off (#512).

Detects a top-level disk image or a multi-piece set inside a Collection package,
runs extraction in a subprocess under a per-System lock, stores minimal
provenance on each ``$MFT`` ProcessedFile (interim fields for #542 to absorb),
and enqueues the existing MFT parser.
"""

from __future__ import annotations

import logging
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any, Optional

from django.utils import timezone

from processor.disk_images.constants import (
    DISK_IMAGE_DETECTED_TYPES,
    DISK_IMAGE_EXTENSIONS,
    ERROR_BITLOCKER,
    ERROR_MESSAGES,
    ERROR_MISSING_PIECE,
    ERROR_UNSUPPORTED,
)
from processor.disk_images.errors import (
    BitLockerVolumeError,
    MissingPieceError,
    UnsupportedImageError,
)
from processor.disk_images.grouping import DiskImageSet, find_disk_image_sets
from processor.disk_images.limits import (
    DiskImageLimitError,
    assert_image_within_max_size,
    assert_org_quota_for_image,
    assert_scratch_capacity,
)
from processor.disk_images.lock import (
    DiskImageLockHeartbeat,
    acquire_disk_image_lock,
    release_disk_image_lock,
)
from processor.disk_images.store import persist_listing_jsonl
from processor.disk_images.subprocess_runner import (
    DiskImageSubprocessError,
    run_extract_subprocess,
)
from processor.file_type_detector import detect_file_signature
from processor.models import CompressedFile, DiskImageProvenance, ProcessedFile, System
from processor.offline_ingest import PHASE_EXTRACTING_IMAGE, PHASE_FAILED, set_ingest_progress

logger = logging.getLogger(__name__)


class DiskImageIngestError(Exception):
    """Terminal disk-image ingest failure with a stable error code."""

    def __init__(self, code: str, message: Optional[str] = None):
        self.code = code
        self.message = message or ERROR_MESSAGES.get(code, code)
        super().__init__(self.message)


def looks_like_disk_image_file(path: Path) -> bool:
    if not path.is_file():
        return False
    hit = detect_file_signature(str(path))
    if hit is not None and hit.detected_type in DISK_IMAGE_DETECTED_TYPES:
        return True
    lower = path.name.lower()
    return any(lower.endswith(ext) for ext in DISK_IMAGE_EXTENSIONS)


def is_zip_archive(path: Path) -> bool:
    return zipfile.is_zipfile(path)


def detect_top_level_image_set(archive_path: Path) -> Optional[DiskImageSet]:
    """When the uploaded object itself is a disk image (not a Collection zip)."""
    if is_zip_archive(archive_path):
        return None
    if not looks_like_disk_image_file(archive_path):
        return None
    hit = detect_file_signature(str(archive_path))
    fmt = hit.detected_type if hit else None
    if fmt == "raw_disk_image":
        fmt = "raw"
    elif fmt == "ewf":
        fmt = "ewf"
    return DiskImageSet(
        format=fmt or "raw",
        primary_path=archive_path,
        piece_paths=(archive_path,),
    )


def stage_image_set_from_zip(
    archive_path: Path,
    extract_dir: Path,
) -> Optional[DiskImageSet]:
    """Unzip a Collection package and return the sole disk-image set, if any.

    Returns ``None`` when the zip is a normal Collection (other evidence files
    present) so the caller keeps the existing unzip → scanner_discovery path.
    """
    from processor.disk_images.grouping import choose_single_image_set

    extract_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path, "r") as zf:
        zf.extractall(extract_dir)
    return choose_single_image_set(find_disk_image_sets(extract_dir), root=extract_dir)


def _fail_system(system: System, code: str, message: str) -> None:
    set_ingest_progress(
        system,
        phase=PHASE_FAILED,
        status="Extraction Failed",
        error_code=code,
        error_message=message,
    )


def _image_id_for(system: System, compressed_file: CompressedFile) -> str:
    return f"sys{system.id}-cf{compressed_file.id}"


def run_extracting_image_phase(
    *,
    system: System,
    compressed_file: CompressedFile,
    archive_path: Path,
    scratch_root: Path,
    raw_folder: Path,
    defer_parsing: bool = False,
    use_subprocess: bool = True,
) -> dict[str, Any]:
    """Run ``extracting_image`` and enqueue MFT parsers for extracted ``$MFT``.

    Returns a result dict. Raises :class:`DiskImageIngestError` on terminal
    failure after recording the error on the System.
    """
    image_set = detect_top_level_image_set(archive_path)
    staged_dir: Optional[Path] = None
    if image_set is None and is_zip_archive(archive_path):
        staged_dir = scratch_root / f"image-set-{compressed_file.id}"
        try:
            image_set = stage_image_set_from_zip(archive_path, staged_dir)
        except MissingPieceError as exc:
            shutil.rmtree(staged_dir, ignore_errors=True)
            staged_dir = None
            _fail_system(
                system, ERROR_MISSING_PIECE, str(exc) or ERROR_MESSAGES[ERROR_MISSING_PIECE]
            )
            compressed_file.status = "Failed"
            compressed_file.save(update_fields=["status"])
            raise DiskImageIngestError(ERROR_MISSING_PIECE, str(exc)) from exc
        except BitLockerVolumeError as exc:
            shutil.rmtree(staged_dir, ignore_errors=True)
            staged_dir = None
            _fail_system(system, ERROR_BITLOCKER, str(exc) or ERROR_MESSAGES[ERROR_BITLOCKER])
            compressed_file.status = "Failed"
            compressed_file.save(update_fields=["status"])
            raise DiskImageIngestError(ERROR_BITLOCKER, str(exc)) from exc
        except UnsupportedImageError as exc:
            shutil.rmtree(staged_dir, ignore_errors=True)
            staged_dir = None
            _fail_system(system, ERROR_UNSUPPORTED, str(exc) or ERROR_MESSAGES[ERROR_UNSUPPORTED])
            compressed_file.status = "Failed"
            compressed_file.save(update_fields=["status"])
            raise DiskImageIngestError(ERROR_UNSUPPORTED, str(exc)) from exc
        except Exception:
            shutil.rmtree(staged_dir, ignore_errors=True)
            staged_dir = None
            raise

    if image_set is None:
        if staged_dir is not None:
            shutil.rmtree(staged_dir, ignore_errors=True)
        return {"handled": False}

    size_bytes = int(
        compressed_file.size_bytes or sum(p.stat().st_size for p in image_set.piece_paths)
    )

    try:
        assert_image_within_max_size(size_bytes)
        assert_org_quota_for_image(system.organization, size_bytes)
        assert_scratch_capacity(scratch_root, size_bytes)
    except DiskImageLimitError as exc:
        _fail_system(system, exc.code, str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise DiskImageIngestError(exc.code, str(exc)) from exc

    if not acquire_disk_image_lock(system.id):
        # Another extract already running for this System — should be rare.
        _fail_system(
            system,
            "unsupported",
            "Disk image extraction already in progress for this system",
        )
        raise DiskImageIngestError(
            "unsupported",
            "Disk image extraction already in progress for this system",
        )

    heartbeat = DiskImageLockHeartbeat(system.id)
    heartbeat.start()
    try:
        set_ingest_progress(
            system,
            phase=PHASE_EXTRACTING_IMAGE,
            bytes_done=0,
            bytes_total=size_bytes,
            status="Extracting",
        )

        image_id = _image_id_for(system, compressed_file)
        extract_scratch = scratch_root / "disk-images" / image_id
        extract_scratch.mkdir(parents=True, exist_ok=True)

        payload = {
            "primary_path": str(image_set.primary_path),
            "piece_paths": [str(p) for p in image_set.piece_paths],
            "scratch_root": str(extract_scratch),
            "image_id": image_id,
            "organization": system.organization_id,
            "system": system.id,
            "format": image_set.format,
        }

        if use_subprocess:
            result = run_extract_subprocess(
                payload,
                heartbeat=lambda: None,
            )
        else:
            from processor.disk_images.ingest_core import extract_image_payload

            result = extract_image_payload(payload)

        if not result.get("ok"):
            code = str(result.get("error_code") or "corrupt")
            message = str(result.get("error_message") or ERROR_MESSAGES.get(code, code))
            _fail_system(system, code, message)
            compressed_file.status = "Failed"
            compressed_file.save(update_fields=["status"])
            raise DiskImageIngestError(code, message)

        before = list(result.get("piece_sha256s") or [])
        after = list(result.get("piece_sha256s_after") or [])
        if before and after and before != after:
            _fail_system(
                system,
                "corrupt",
                "Disk image SHA-256 changed during processing",
            )
            raise DiskImageIngestError(
                "corrupt",
                "Disk image SHA-256 changed during processing",
            )

        raw_folder.mkdir(parents=True, exist_ok=True)
        extracted = list(result.get("extracted") or [])
        parsing_tasks: list[str] = []

        listing_path = result.get("listing_path")
        listing_stored = 0
        if listing_path:
            listing_stored = persist_listing_jsonl(
                listing_path,
                system=system,
                image_id=image_id,
                replace=True,
            )
        elif int(result.get("listing_row_count") or 0) > 0:
            logger.warning(
                "Disk image listing rows reported but listing_path missing for system %s",
                system.id,
            )

        for item in extracted:
            src = Path(item["path"])
            dest_dir = raw_folder / "disk_image" / f"p{item['partition_index']}"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / "$MFT"
            shutil.copyfile(src, dest)

            processed = ProcessedFile.objects.create(
                system=system,
                file_name="$MFT",
                file_path=str(dest),
                file_type="mft",
                parser_name="mft2es",
                status="PENDING",
                started_at=timezone.now(),
                heartbeat_at=timezone.now(),
                parse_generation=1,
                parse_attempts=1,
                detected_type="mft",
                routing_method="disk_image",
                routing_confidence=1.0,
                size_bytes=int(item.get("size") or dest.stat().st_size),
            )
            # Interim image-level fields: #542 / #533 will own the shared
            # container-metadata record; this row should then link instead of
            # duplicating size/hash facts.
            DiskImageProvenance.objects.create(
                processed_file=processed,
                image_name=str(result.get("image_name") or image_set.primary_path.name),
                image_size_bytes=int(result.get("image_size_bytes") or size_bytes),
                image_sha256=str(result.get("image_sha256") or ""),
                piece_sha256s=before,
                ewf_stored_hashes=result.get("ewf_stored_hashes"),
                ewf_hashes_verified=result.get("ewf_hashes_verified"),
                partition_index=int(item["partition_index"]),
                partition_offset=int(item["offset"]),
            )

            if not defer_parsing:
                from processor.tasks import process_parser_task

                task = process_parser_task.delay(
                    str(dest),
                    "mft2es",
                    "",
                    system.id,
                    {
                        "processed_file_id": processed.id,
                        "parse_generation": processed.parse_generation,
                    },
                )
                parsing_tasks.append(task.id)

        # Prefer hostname/OS from registry hives when the NTFS volume exposes them.
        # Soft-fail: Confirm details keeps the filename fallback when hives are absent.
        try:
            from processor.disk_images.host_hives import extract_host_hives_from_paths
            from processor.disk_images.store import iter_listing_jsonl
            from processor.tasks import _extract_system_info_from_raw

            hive_rows: list[dict] = []
            if listing_path:
                hive_rows = list(iter_listing_jsonl(Path(str(listing_path))))
            if hive_rows:
                extract_host_hives_from_paths(
                    image_set.piece_paths,
                    raw_folder,
                    listing_rows=hive_rows,
                    image_format=image_set.format,
                )
            _extract_system_info_from_raw(system, str(raw_folder))
        except Exception:
            logger.info(
                "Disk image host-info extract skipped for system %s",
                system.id,
                exc_info=True,
            )

        compressed_file.status = "Extracted"
        compressed_file.extracted_file_count = len(extracted)
        compressed_file.save(update_fields=["status", "extracted_file_count"])

        if defer_parsing:
            from processor.offline_ingest import PHASE_READY
            from processor.tasks import SYSTEM_STATUS_AWAITING_CONFIRMATION

            set_ingest_progress(
                system,
                phase=PHASE_READY,
                bytes_done=size_bytes,
                bytes_total=size_bytes,
                status=SYSTEM_STATUS_AWAITING_CONFIRMATION,
            )
        else:
            from processor.offline_ingest import PHASE_READY

            set_ingest_progress(
                system,
                phase=PHASE_READY,
                bytes_done=size_bytes,
                bytes_total=size_bytes,
                status="Parsing in Progress" if parsing_tasks else "Ready for Analysis",
            )
            if not parsing_tasks:
                # Listing-only / no $MFT — still a successful open with rows.
                if int(result.get("listing_row_count") or 0) <= 0:
                    _fail_system(
                        system,
                        "no_listing",
                        ERROR_MESSAGES["no_listing"],
                    )
                    raise DiskImageIngestError("no_listing")

        return {
            "handled": True,
            "parsing_tasks": parsing_tasks,
            "extracted_count": len(extracted),
            "listing_row_count": int(result.get("listing_row_count") or 0),
            "listing_stored": listing_stored,
            "image_sha256": result.get("image_sha256"),
            "notes": result.get("notes") or [],
        }
    except DiskImageSubprocessError as exc:
        _fail_system(system, exc.code, str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise DiskImageIngestError(exc.code, str(exc)) from exc
    except DiskImageIngestError:
        raise
    except Exception as exc:
        logger.exception("Disk image ingest failed for system %s", system.id)
        _fail_system(system, "corrupt", str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise DiskImageIngestError("corrupt", str(exc)) from exc
    finally:
        heartbeat.stop()
        release_disk_image_lock(system.id)
        if staged_dir is not None:
            shutil.rmtree(staged_dir, ignore_errors=True)


def should_attempt_disk_image_ingest(archive_path: Path) -> bool:
    """True when the uploaded object looks like a disk image or may contain one."""
    if looks_like_disk_image_file(archive_path) and not is_zip_archive(archive_path):
        return True
    if is_zip_archive(archive_path):
        # Cheap peek: any disk-image-like member names.
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for name in zf.namelist():
                    lower = os.path.basename(name).lower()
                    if any(lower.endswith(ext) for ext in DISK_IMAGE_EXTENSIONS):
                        return True
        except zipfile.BadZipFile:
            return False
    return False
