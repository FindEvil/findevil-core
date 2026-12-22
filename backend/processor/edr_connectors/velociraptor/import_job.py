"""Import raw files from an existing Velociraptor collection (ACs 29–34).

Read-only against Velociraptor: only allowlisted ``flows`` / ``uploads`` queries
and ``VFSGetBuffer``. Never calls a write plugin on the server.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
from datetime import datetime
from typing import Any, Callable

from django.conf import settings
from django.utils import timezone

from processor.edr_connectors.velociraptor.archive_safety import (
    UnsafeArchiveError,
    inspect_archive_file,
)
from processor.edr_connectors.velociraptor.client import VelociraptorClient
from processor.edr_connectors.velociraptor.collections import (
    COLLECTION_CAP_MESSAGE,
    FLOWS_QUERY,
    UPLOADS_QUERY,
    CollectionListError,
    _artifacts_from_flow,
    _upload_size,
    assert_listed_collection_within_cap,
    parse_flow_collected_at,
    system_client_id,
    upload_components,
    upload_original_path,
)
from processor.edr_connectors.velociraptor.config import parse_api_client_yaml
from processor.edr_connectors.velociraptor.import_storage import (
    ImportDestination,
    head_uploaded_size,
    multipart_upload_local_file,
    resolve_import_destination,
    velociraptor_object_key,
)
from processor.edr_connectors.velociraptor.limits import (
    LimitValidationError,
    assert_file_within_cap,
)
from processor.edr_connectors.velociraptor.paths import UnsafePathError, normalize_upload_path
from processor.falcon_acquire import ensure_acquisitions_dir
from processor.integration_crypto import decrypt_secret
from processor.models import (
    AcquisitionArtifact,
    AcquisitionJob,
    Organization,
    OrganizationVelociraptorIntegration,
    System,
    SystemAcquisition,
    VelociraptorImportedFile,
)
from processor.storage_backends.quota import (
    QuotaExceededError,
    assert_quota,
    increment_storage_used,
)

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, str, int | None, int | None], None]

MIN_VFS_CHUNK = 1 * 1024 * 1024
MAX_VFS_CHUNK = 4 * 1024 * 1024
DEFAULT_VFS_CHUNK = 2 * 1024 * 1024
DEFAULT_FREE_DISK_MARGIN = 64 * 1024 * 1024

FILE_CAP_MESSAGE = (
    "This file is larger than the organization's per-file Velociraptor "
    "limit. An admin can raise the limit."
)
QUOTA_MESSAGE = (
    "This import would exceed the organization's storage quota. An admin can raise the quota."
)
DISK_MESSAGE = "There is not enough free disk space on this server to import the next file."
CONNECTION_GONE_MESSAGE = "The Velociraptor connection was removed. Files already stored are kept."


class ImportAborted(RuntimeError):
    """Stop the job (collection cap, quota, disk, cancelled, connection gone)."""


def client_for_integration(
    integration: OrganizationVelociraptorIntegration,
) -> VelociraptorClient:
    yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
    config = parse_api_client_yaml(yaml_plain)
    return VelociraptorClient(
        config,
        host=integration.server_address,
        port=int(integration.api_port),
        org_id=integration.velociraptor_org_id or "",
    )


def vfs_chunk_bytes() -> int:
    raw = int(getattr(settings, "VELOCIRAPTOR_VFS_CHUNK_BYTES", DEFAULT_VFS_CHUNK))
    return max(MIN_VFS_CHUNK, min(MAX_VFS_CHUNK, raw))


def _free_disk_margin() -> int:
    return int(getattr(settings, "VELOCIRAPTOR_FREE_DISK_MARGIN_BYTES", DEFAULT_FREE_DISK_MARGIN))


def _enough_free_disk(path: str, needed: int) -> bool:
    probe = path if os.path.exists(path) else os.path.dirname(path) or "."
    try:
        free = shutil.disk_usage(probe).free
    except OSError:
        return True
    return free >= int(needed) + _free_disk_margin()


def _sha256_and_size(path: str) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def part_path_for(tmp_dir: str, job_id: int, normalized: str) -> str:
    """Unique ``.part`` name from the normalized path, not from its length."""
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]
    return os.path.join(tmp_dir, f"{job_id}_{digest}.part")


def local_copy_path(save_dir: str, storage_folder: str, normalized: str) -> str:
    """Local acquisitions copy under the job folder and the normalized path."""
    folder = storage_folder or "job"
    root = os.path.normpath(os.path.join(save_dir, folder))
    dest = os.path.normpath(os.path.join(root, normalized))
    if dest != root and not dest.startswith(root + os.sep):
        raise UnsafePathError("Normalized path escapes the local staging folder.")
    os.makedirs(os.path.dirname(dest) or root, exist_ok=True)
    return dest


def download_vfs_to_part(
    client: VelociraptorClient,
    *,
    components: list[str],
    client_id: str,
    dest_part: str,
    max_bytes: int | None = None,
) -> int:
    """Stream VFSGetBuffer in 1–4 MiB chunks until a short or empty read.

    Listed size is a hint for caps only. AC 28: reported sizes can be wrong,
    so the download does not stop at the listed size.
    """
    os.makedirs(os.path.dirname(dest_part) or ".", exist_ok=True)
    chunk = vfs_chunk_bytes()
    offset = 0
    with open(dest_part, "wb") as handle:
        while True:
            data = client.vfs_get_buffer(
                components=components,
                offset=offset,
                length=chunk,
                client_id=client_id,
            )
            if not data:
                break
            handle.write(data)
            offset += len(data)
            if max_bytes is not None and offset > max_bytes:
                break
            if len(data) < chunk:
                break
    return offset


def _flow_row(client: VelociraptorClient, client_id: str, flow_id: str) -> dict[str, Any] | None:
    for row in client.run_query(FLOWS_QUERY, {"ClientId": client_id}):
        if not isinstance(row, dict):
            continue
        sid = str(row.get("session_id") or row.get("SessionId") or row.get("flow_id") or "")
        if sid == flow_id:
            return row
    return None


def create_import_job(
    *,
    case: Organization,
    system: System,
    integration: OrganizationVelociraptorIntegration,
    flow_id: str,
    initiated_by,
    client: VelociraptorClient,
) -> AcquisitionJob:
    """Create a queued AcquisitionJob with provider/provenance (AC 29)."""
    client_id = system_client_id(system)
    if not client_id:
        raise CollectionListError("This system has no Velociraptor client id. Sync agents first.")
    flow = _flow_row(client, client_id, flow_id)
    if flow is None:
        raise CollectionListError("That collection was not found for this system.")
    artifacts = _artifacts_from_flow(flow) if flow else []
    collected_at = parse_flow_collected_at(flow) if flow else None
    listed_bytes = 0
    if flow:
        listed_bytes = int(flow.get("total_uploaded_bytes") or flow.get("TotalUploadedBytes") or 0)
        if listed_bytes <= 0:
            for row in client.run_query(UPLOADS_QUERY, {"ClientId": client_id, "FlowId": flow_id}):
                if isinstance(row, dict):
                    listed_bytes += _upload_size(row)
    assert_listed_collection_within_cap(listed_bytes, integration.max_collection_bytes)

    dest = resolve_import_destination(case)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    job = AcquisitionJob.objects.create(
        organization=case,
        system=system,
        initiated_by=initiated_by if getattr(initiated_by, "is_authenticated", False) else None,
        source=AcquisitionJob.SOURCE_EDR,
        provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
        provenance_server=f"{integration.server_address}:{integration.api_port}",
        provenance_client_id=client_id,
        provenance_flow_id=flow_id,
        provenance_artifacts=artifacts,
        provenance_collected_at=collected_at,
        status=AcquisitionJob.STATUS_QUEUED,
        storage_folder=f"job_vr_{flow_id}_{stamp}",
        summary={
            "provider": AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            "client_id": client_id,
            "flow_id": flow_id,
            "listed_bytes": listed_bytes,
            "storage_kind": dest.kind,
            "storage_notice": dest.notice,
            "storage_provider": dest.storage_provider,
            "storage_bucket": dest.bucket,
        },
    )
    return job


def execute_import_job(
    job: AcquisitionJob,
    *,
    client: VelociraptorClient | None = None,
    on_progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Download uploads, store them, stage raw/, start parse (AC 29–33)."""

    def progress(phase: str, message: str, current: int | None = None, total: int | None = None):
        if on_progress:
            on_progress(phase, message, current, total)

    job.refresh_from_db()
    if job.status == AcquisitionJob.STATUS_CANCELLED:
        return {"success": False, "status": job.status, "error": "cancelled"}

    case = job.organization
    system = job.system
    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if integration is None:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = CONNECTION_GONE_MESSAGE
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "status": job.status, "error": job.error}

    client_id = job.provenance_client_id or system_client_id(system)
    flow_id = job.provenance_flow_id
    vr = client or client_for_integration(integration)
    dest = resolve_import_destination(case)
    summary = dict(job.summary or {})
    summary.update(
        {
            "storage_kind": dest.kind,
            "storage_notice": dest.notice,
            "storage_provider": dest.storage_provider,
            "storage_bucket": dest.bucket,
        }
    )
    job.status = AcquisitionJob.STATUS_RUNNING
    job.started_at = timezone.now()
    job.summary = summary
    job.save(update_fields=["status", "started_at", "summary"])

    save_dir = ensure_acquisitions_dir(system)
    tmp_dir = os.path.join(save_dir, f".vr_import_{job.id}")
    os.makedirs(tmp_dir, exist_ok=True)

    succeeded = 0
    failed = 0
    skipped = 0
    running_bytes = 0
    file_results: list[dict[str, Any]] = []

    try:
        uploads = vr.run_query(UPLOADS_QUERY, {"ClientId": client_id, "FlowId": flow_id})
        total_files = len(uploads)
        progress("listing", f"Importing {total_files} file(s)", 0, total_files)

        for index, row in enumerate(uploads, start=1):
            job.refresh_from_db(fields=["status"])
            if job.status == AcquisitionJob.STATUS_CANCELLED:
                raise ImportAborted("cancelled")
            if not isinstance(row, dict):
                continue
            result = _import_one_upload(
                job=job,
                system=system,
                case=case,
                integration=integration,
                dest=dest,
                vr=vr,
                client_id=client_id,
                flow_id=flow_id,
                row=row,
                tmp_dir=tmp_dir,
                save_dir=save_dir,
                running_bytes=running_bytes,
            )
            file_results.append(result)
            status = result.get("status")
            size = int(result.get("size_bytes") or 0)
            if status == "success":
                succeeded += 1
                running_bytes += size
            elif status == "skipped":
                skipped += 1
            else:
                failed += 1
            progress("artifact", result.get("message") or "", index, total_files)
    except ImportAborted as exc:
        summary["files"] = file_results
        summary.update(
            {
                "total": succeeded + failed + skipped,
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
            }
        )
        job.summary = summary
        if str(exc) == "cancelled" or job.status == AcquisitionJob.STATUS_CANCELLED:
            job.status = AcquisitionJob.STATUS_CANCELLED
            job.error = "Import cancelled. Files already stored are kept."
        else:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = str(exc)
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "summary", "completed_at"])
        return {"success": False, "status": job.status, "error": job.error, "summary": summary}
    except Exception as exc:
        logger.exception("Velociraptor collection import failed for job %s", job.id)
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = str(exc)[:2000]
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "status": job.status, "error": job.error}

    summary.update(
        {
            "total": succeeded + failed + skipped,
            "succeeded": succeeded,
            "failed": failed,
            "skipped": skipped,
            "files": file_results,
            "running_bytes": running_bytes,
        }
    )
    summary.pop("phase", None)
    stopped_at_cap = bool(summary.get("stopped_at_max_bytes"))
    job.completed_at = timezone.now()
    if failed == 0 and succeeded > 0:
        if stopped_at_cap:
            job.status = AcquisitionJob.STATUS_PARTIAL
        else:
            job.status = AcquisitionJob.STATUS_COMPLETE
        job.error = ""
    elif succeeded == 0:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = job.error or "All files failed to import."
    else:
        job.status = AcquisitionJob.STATUS_PARTIAL
        job.error = ""
    job.summary = summary
    job.save(update_fields=["status", "summary", "completed_at", "error"])

    parse_task_id = None
    if succeeded > 0:
        from processor.registry_staging import stage_edr_job_to_raw
        from processor.tasks import scan_and_parse_system_task

        staging = stage_edr_job_to_raw(job, system)
        summary.update(staging)
        job.summary = summary
        job.save(update_fields=["summary"])
        if staging.get("staging_status") in ("complete", "partial"):
            parse_result = scan_and_parse_system_task.delay(system.id, job.id)
            parse_task_id = parse_result.id
            summary["parse_task_id"] = parse_task_id
            job.summary = summary
            job.save(update_fields=["summary"])

    return {
        "success": job.status in (AcquisitionJob.STATUS_COMPLETE, AcquisitionJob.STATUS_PARTIAL),
        "job_id": job.id,
        "status": job.status,
        "summary": summary,
        "error": job.error or None,
        "parse_task_id": parse_task_id,
    }


def _import_one_upload(
    *,
    job: AcquisitionJob,
    system: System,
    case: Organization,
    integration: OrganizationVelociraptorIntegration,
    dest: ImportDestination,
    vr: VelociraptorClient,
    client_id: str,
    flow_id: str,
    row: dict[str, Any],
    tmp_dir: str,
    save_dir: str,
    running_bytes: int,
) -> dict[str, Any]:
    original = upload_original_path(row)
    try:
        normalized = normalize_upload_path(original)
    except UnsafePathError as exc:
        _record_failed_artifact(job, original, str(exc))
        return {"status": "failed", "path": original, "message": str(exc), "size_bytes": 0}

    listed_size = _upload_size(row)
    try:
        if listed_size:
            assert_file_within_cap(listed_size, integration.max_file_bytes)
    except LimitValidationError:
        _record_skipped_artifact(job, original, FILE_CAP_MESSAGE)
        return {
            "status": "skipped",
            "path": normalized,
            "message": FILE_CAP_MESSAGE,
            "size_bytes": listed_size,
        }

    projected = running_bytes + int(listed_size or 0)
    if listed_size and projected > int(integration.max_collection_bytes):
        raise ImportAborted(COLLECTION_CAP_MESSAGE)

    existing = VelociraptorImportedFile.objects.filter(
        organization=case,
        client_id=client_id,
        flow_id=flow_id,
        normalized_path=normalized,
    ).first()

    components = upload_components(row)
    if not components:
        _record_failed_artifact(job, original, "Upload is missing VFS path components.")
        return {
            "status": "failed",
            "path": normalized,
            "message": "Upload is missing VFS path components.",
            "size_bytes": 0,
        }

    # Idempotency (AC 33): download (or resume a .part), then skip only when
    # the computed size and SHA-256 both match the stored import.
    # Interrupted import: a kept .part is reused and not downloaded again.

    part_path = existing.part_path if existing and existing.part_path else ""
    if not part_path or not os.path.isfile(part_path):
        part_path = part_path_for(tmp_dir, job.id, normalized)
        reserve = max(int(listed_size or 1), 1)
        if not _enough_free_disk(tmp_dir, reserve):
            raise ImportAborted(DISK_MESSAGE)
        try:
            assert_quota(case, reserve)
        except QuotaExceededError as exc:
            raise ImportAborted(QUOTA_MESSAGE) from exc
        try:
            download_vfs_to_part(
                vr,
                components=components,
                client_id=client_id,
                dest_part=part_path,
                max_bytes=int(integration.max_file_bytes),
            )
        except Exception as exc:
            logger.warning("VFSGetBuffer failed for %s: %s", normalized, exc)
            _record_failed_artifact(
                job, original, "Could not download this file from Velociraptor."
            )
            return {
                "status": "failed",
                "path": normalized,
                "message": "Could not download this file from Velociraptor.",
                "size_bytes": 0,
            }

    sha256, actual_size = _sha256_and_size(part_path)
    try:
        assert_file_within_cap(actual_size, integration.max_file_bytes)
    except LimitValidationError:
        _keep_part(existing, case, client_id, flow_id, normalized, part_path, sha256, actual_size)
        _record_skipped_artifact(job, original, FILE_CAP_MESSAGE)
        return {
            "status": "skipped",
            "path": normalized,
            "message": FILE_CAP_MESSAGE,
            "size_bytes": actual_size,
        }

    if running_bytes + actual_size > int(integration.max_collection_bytes):
        _keep_part(existing, case, client_id, flow_id, normalized, part_path, sha256, actual_size)
        raise ImportAborted(COLLECTION_CAP_MESSAGE)

    try:
        inspect_archive_file(part_path)
    except UnsafeArchiveError as exc:
        _record_failed_artifact(job, original, str(exc))
        return {
            "status": "failed",
            "path": normalized,
            "message": str(exc),
            "size_bytes": actual_size,
        }

    if (
        existing
        and existing.uploaded
        and existing.sha256 == sha256
        and existing.size_bytes == actual_size
    ):
        _delete_part(part_path)
        return {
            "status": "skipped",
            "path": normalized,
            "message": "Already imported (same size and SHA-256).",
            "size_bytes": actual_size,
            "sha256": sha256,
        }

    try:
        assert_quota(case, actual_size)
    except QuotaExceededError as exc:
        _keep_part(existing, case, client_id, flow_id, normalized, part_path, sha256, actual_size)
        raise ImportAborted(QUOTA_MESSAGE) from exc

    local_final = local_copy_path(save_dir, job.storage_folder or f"job_{job.id}", normalized)
    object_key = ""
    cloud_ok = False
    cloud_error = ""
    if dest.is_local or dest.resolved is None:
        shutil.copy2(part_path, local_final)
        increment_storage_used(case, actual_size)
        _delete_part(part_path)
        part_path = ""
    else:
        object_key = velociraptor_object_key(case, system, flow_id, normalized)
        try:
            multipart_upload_local_file(dest.resolved, part_path, object_key)
            remote_size = head_uploaded_size(dest.resolved, object_key)
            if remote_size != actual_size:
                raise RuntimeError("Uploaded object size does not match the local file.")
            increment_storage_used(case, actual_size)
            shutil.copy2(part_path, local_final)
            _delete_part(part_path)
            part_path = ""
            cloud_ok = True
        except Exception as exc:
            logger.warning("Velociraptor bucket upload failed for %s: %s", normalized, exc)
            cloud_error = "Cloud upload failed. The local copy is kept until a successful re-import or the job is cancelled."
            shutil.copy2(part_path, local_final)
            increment_storage_used(case, actual_size)
            # Keep .part until success/cancel (AC 29a).
            _keep_part(
                existing, case, client_id, flow_id, normalized, part_path, sha256, actual_size
            )

    acquisition = SystemAcquisition.objects.create(
        system=system,
        organization=case,
        job=job,
        initiated_by=job.initiated_by,
        remote_path=original,
        local_filename=os.path.basename(normalized) or "unnamed",
        local_path=local_final,
        sha256=sha256,
        size_bytes=actual_size,
        status=(
            SystemAcquisition.STATUS_SUCCESS if not cloud_error else SystemAcquisition.STATUS_FAILED
        ),
        error=cloud_error,
        cloud_object_key=object_key if cloud_ok else "",
        cloud_uploaded_at=timezone.now() if cloud_ok else None,
        cloud_upload_error=cloud_error,
        storage_provider=dest.storage_provider if cloud_ok else "",
        storage_bucket=dest.bucket if cloud_ok else "",
    )
    AcquisitionArtifact.objects.create(
        job=job,
        label=os.path.basename(normalized) or original,
        remote_path=original,
        status=(
            AcquisitionArtifact.STATUS_SUCCESS
            if not cloud_error
            else AcquisitionArtifact.STATUS_FAILED
        ),
        error=cloud_error,
        system_acquisition=acquisition,
        started_at=timezone.now(),
        completed_at=timezone.now(),
    )

    VelociraptorImportedFile.objects.update_or_create(
        organization=case,
        client_id=client_id,
        flow_id=flow_id,
        normalized_path=normalized,
        defaults={
            "sha256": sha256,
            "size_bytes": actual_size,
            "uploaded": cloud_ok or dest.is_local,
            "part_path": part_path if cloud_error else "",
            "system_acquisition": acquisition,
            "job": job,
        },
    )

    if cloud_error:
        return {
            "status": "failed",
            "path": normalized,
            "message": cloud_error,
            "size_bytes": actual_size,
            "sha256": sha256,
        }
    return {
        "status": "success",
        "path": normalized,
        "message": f"Imported {normalized}",
        "size_bytes": actual_size,
        "sha256": sha256,
        "object_key": object_key or None,
        "local_only": dest.is_local,
    }


def _keep_part(
    existing: VelociraptorImportedFile | None,
    case: Organization,
    client_id: str,
    flow_id: str,
    normalized: str,
    part_path: str,
    sha256: str,
    size_bytes: int,
) -> None:
    VelociraptorImportedFile.objects.update_or_create(
        organization=case,
        client_id=client_id,
        flow_id=flow_id,
        normalized_path=normalized,
        defaults={
            "sha256": sha256,
            "size_bytes": size_bytes,
            "uploaded": False,
            "part_path": part_path,
            "system_acquisition": existing.system_acquisition if existing else None,
            "job": existing.job if existing else None,
        },
    )


def _delete_part(path: str) -> None:
    if path and os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            logger.warning("Could not delete .part file %s", path)


def _record_failed_artifact(job: AcquisitionJob, remote_path: str, error: str) -> None:
    AcquisitionArtifact.objects.create(
        job=job,
        label=os.path.basename(remote_path.replace("\\", "/")) or remote_path,
        remote_path=remote_path,
        status=AcquisitionArtifact.STATUS_FAILED,
        error=error,
        completed_at=timezone.now(),
    )
    SystemAcquisition.objects.create(
        system=job.system,
        organization=job.organization,
        job=job,
        initiated_by=job.initiated_by,
        remote_path=remote_path,
        status=SystemAcquisition.STATUS_FAILED,
        error=error,
    )


def _record_skipped_artifact(job: AcquisitionJob, remote_path: str, error: str) -> None:
    AcquisitionArtifact.objects.create(
        job=job,
        label=os.path.basename(remote_path.replace("\\", "/")) or remote_path,
        remote_path=remote_path,
        status=AcquisitionArtifact.STATUS_SKIPPED,
        error=error,
        completed_at=timezone.now(),
    )
