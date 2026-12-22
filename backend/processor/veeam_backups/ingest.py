"""Veeam``.vbk`` ingest wiring through ``extracting_image`` (#525)."""

from __future__ import annotations

import logging
import os
import shutil
import zipfile
from pathlib import Path
from typing import Any, Optional

from django.utils import timezone

from processor.disk_images.constants import ERROR_MESSAGES as DISK_ERROR_MESSAGES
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
from processor.file_type_detector import detect_file_signature
from processor.models import (
    CompressedFile,
    DiskImageProvenance,
    ProcessedFile,
    System,
    VeeamBackupProvenance,
)
from processor.offline_ingest import PHASE_EXTRACTING_IMAGE, PHASE_FAILED, set_ingest_progress
from processor.veeam_backups.constants import DETECTED_TYPE_VEEAM_VBK
from processor.veeam_backups.errors import ERROR_MESSAGES as VEEAM_ERROR_MESSAGES
from processor.veeam_backups.errors import ERROR_VBK_IN_PACKAGE
from processor.veeam_backups.handoff import extract_veeam_handoff_payload
from processor.veeam_backups.subprocess_runner import (
    VeeamSubprocessError,
    run_veeam_handoff_subprocess,
)

logger = logging.getLogger(__name__)

_VBK_EXTENSION = ".vbk"


class VeeamIngestError(Exception):
    def __init__(self, code: str, message: Optional[str] = None):
        self.code = code
        self.message = (
            message or VEEAM_ERROR_MESSAGES.get(code) or DISK_ERROR_MESSAGES.get(code, code)
        )
        super().__init__(self.message)


def _fail_system(system: System, code: str, message: str) -> None:
    set_ingest_progress(
        system,
        phase=PHASE_FAILED,
        status="Extraction Failed",
        error_code=code,
        error_message=message,
    )


def zip_archive_contains_vbk(path: Path) -> bool:
    if not zipfile.is_zipfile(path):
        return False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return any(
                os.path.basename(name).lower().endswith(_VBK_EXTENSION) for name in zf.namelist()
            )
    except zipfile.BadZipFile:
        return False


def looks_like_veeam_vbk(path: Path) -> bool:
    if not path.is_file() or zipfile.is_zipfile(path):
        return False
    hit = detect_file_signature(str(path))
    if hit is not None and hit.detected_type == DETECTED_TYPE_VEEAM_VBK:
        return True
    return path.suffix.lower() == _VBK_EXTENSION and hit is not None


def should_attempt_veeam_ingest(archive_path: Path) -> bool:
    return looks_like_veeam_vbk(archive_path)


def refuse_vbk_inside_package(archive_path: Path) -> bool:
    """Return True when ingest must fail because a Collection zip holds a ``.vbk``."""
    return zip_archive_contains_vbk(archive_path)


def _image_id_for(system: System, compressed_file: CompressedFile) -> str:
    return f"sys{system.id}-vbk{compressed_file.id}"


def _error_message_for_code(code: str, result: Optional[dict[str, Any]] = None) -> str:
    if result and result.get("error_message"):
        return str(result["error_message"])
    if code in VEEAM_ERROR_MESSAGES:
        return VEEAM_ERROR_MESSAGES[code]
    return DISK_ERROR_MESSAGES.get(code, code)


def run_veeam_extracting_image_phase(
    *,
    system: System,
    compressed_file: CompressedFile,
    archive_path: Path,
    scratch_root: Path,
    raw_folder: Path,
    defer_parsing: bool = False,
    use_subprocess: bool = True,
) -> dict[str, Any]:
    """Run ``extracting_image`` for a top-level Veeam``.vbk`` upload."""
    if not looks_like_veeam_vbk(archive_path):
        return {"handled": False}

    enqueue_parses = not defer_parsing
    size_bytes = int(compressed_file.size_bytes or archive_path.stat().st_size)

    try:
        assert_image_within_max_size(size_bytes)
        assert_org_quota_for_image(system.organization, size_bytes)
        assert_scratch_capacity(scratch_root, size_bytes)
    except DiskImageLimitError as exc:
        _fail_system(system, exc.code, str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise VeeamIngestError(exc.code, str(exc)) from exc

    if not acquire_disk_image_lock(system.id):
        _fail_system(
            system,
            "unsupported",
            "Disk image extraction already in progress for this system",
        )
        raise VeeamIngestError(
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
        extract_scratch = scratch_root / "veeam-backups" / image_id
        extract_scratch.mkdir(parents=True, exist_ok=True)

        payload = {
            "vbk_path": str(archive_path),
            "scratch_root": str(extract_scratch),
            "image_id": image_id,
            "organization": system.organization_id,
            "system": system.id,
            "uploaded_name": archive_path.name,
            "uploaded_sha256": compressed_file.sha256 or None,
            "verify": True,
        }

        if use_subprocess:
            result = run_veeam_handoff_subprocess(payload, heartbeat=lambda: None)
        else:
            result = extract_veeam_handoff_payload(payload)

        if not result.get("ok"):
            code = str(result.get("error_code") or "corrupt")
            message = _error_message_for_code(code, result)
            _fail_system(system, code, message)
            compressed_file.status = "Failed"
            compressed_file.save(update_fields=["status"])
            raise VeeamIngestError(code, message)

        before = result.get("uploaded_sha256")
        after = result.get("uploaded_sha256_after")
        if before and after and before != after:
            _fail_system(system, "corrupt", "Veeam backup SHA-256 changed during processing")
            raise VeeamIngestError("corrupt", "Veeam backup SHA-256 changed during processing")

        vbk_prov = dict(result.get("vbk_provenance") or {})
        VeeamBackupProvenance.objects.update_or_create(
            system=system,
            defaults={
                "file_name": vbk_prov.get("file_name") or archive_path.name,
                "size_bytes": int(vbk_prov.get("size_bytes") or size_bytes),
                "sha256": str(vbk_prov.get("sha256") or compressed_file.sha256 or ""),
                "format_version": int(vbk_prov.get("format_version") or 0),
                "metadata_checksum_verified": bool(
                    vbk_prov.get("metadata_checksum_verified", False)
                ),
                "machine_name": str(vbk_prov.get("machine_name") or "")[:255],
            },
        )

        mft_prov_by_partition = {
            int(item.get("partition_index", 0)): item
            for item in (result.get("mft_provenance") or [])
        }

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

        for item in extracted:
            src = Path(item["path"])
            partition_index = int(item["partition_index"])
            dest_dir = raw_folder / "disk_image" / f"p{partition_index}"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / "$MFT"
            shutil.copyfile(src, dest)

            mft_meta = mft_prov_by_partition.get(partition_index, {})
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
                routing_method="veeam_backup",
                routing_confidence=1.0,
                size_bytes=int(item.get("size") or dest.stat().st_size),
            )
            DiskImageProvenance.objects.create(
                processed_file=processed,
                image_name=str(vbk_prov.get("file_name") or archive_path.name),
                image_size_bytes=int(vbk_prov.get("size_bytes") or size_bytes),
                image_sha256=str(vbk_prov.get("sha256") or compressed_file.sha256 or ""),
                piece_sha256s=[],
                partition_index=partition_index,
                partition_offset=int(item.get("offset") or 0),
                veeam_inner_path=str(mft_meta.get("inner_path") or "")[:512],
                veeam_disk_stream_sha256=str(mft_meta.get("disk_stream_sha256") or "")[:64],
            )
            if enqueue_parses:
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

        logger.info(
            "veeam_handoff_ok system_id=%s listing_rows=%s extracted=%s",
            system.id,
            int(result.get("listing_row_count") or 0),
            len(extracted),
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

        return {
            "handled": True,
            "veeam": True,
            "parsing_tasks": parsing_tasks,
            "extracted_count": len(extracted),
            "listing_row_count": int(result.get("listing_row_count") or 0),
            "listing_stored": listing_stored,
            "vbk_sha256": vbk_prov.get("sha256"),
            "notes": result.get("notes") or [],
        }
    except VeeamSubprocessError as exc:
        _fail_system(system, exc.code, str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise VeeamIngestError(exc.code, str(exc)) from exc
    except VeeamIngestError:
        raise
    except Exception as exc:
        logger.exception("Veeam ingest failed for system_id=%s", system.id)
        _fail_system(system, "corrupt", str(exc))
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        raise VeeamIngestError("corrupt", str(exc)) from exc
    finally:
        heartbeat.stop()
        release_disk_image_lock(system.id)


def fail_vbk_in_package(
    *,
    system: System,
    compressed_file: CompressedFile,
) -> None:
    """Mark ingest failed when a Collection package contains a``.vbk``."""
    message = VEEAM_ERROR_MESSAGES[ERROR_VBK_IN_PACKAGE]
    _fail_system(system, ERROR_VBK_IN_PACKAGE, message)
    compressed_file.status = "Failed"
    compressed_file.save(update_fields=["status"])
    raise VeeamIngestError(ERROR_VBK_IN_PACKAGE, message)
