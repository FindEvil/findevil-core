"""Orchestrate multi-artifact acquisition jobs."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Callable, Optional

from django.utils import timezone

if TYPE_CHECKING:
    from .falcon_acquire import AcquireResult

from .acquisition_profiles import get_profile
from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_acquire import acquire_file_in_session, ensure_acquisitions_dir
from .falcon_crypto import decrypt_secret
from .models import (
    AcquisitionArtifact,
    AcquisitionJob,
    OrganizationFalconIntegration,
    System,
    SystemAcquisition,
)

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[str, str, Optional[int], Optional[int]], None]

# Per-artifact RTR pull retries (transient Falcon/network timeouts).
ARTIFACT_MAX_ATTEMPTS = 3
ARTIFACT_RETRY_BASE_DELAY_SEC = 15

# Jobs left in Celery PENDING this long are treated as worker-unavailable.
STALE_QUEUED_JOB_SECONDS = 120

_RETRYABLE_ERROR_KEYWORDS = (
    "timeout",
    "timed out",
    "connection",
    "temporarily unavailable",
    "425",
    "429",
    "502",
    "503",
    "504",
    "empty download",
    "could not initialize rtr",
)


def _is_retryable_acquire_error(error: str) -> bool:
    """Return True when an artifact failure may succeed on retry."""
    text = (error or "").strip().lower()
    if not text:
        return False
    return any(keyword in text for keyword in _RETRYABLE_ERROR_KEYWORDS)


def _acquire_artifact_with_retries(
    connector: CrowdStrikeConnector,
    session_id: str,
    remote_path: str,
    save_dir: str,
    *,
    label: str,
    on_progress: Callable[[str, str], None] | None = None,
    max_attempts: int = ARTIFACT_MAX_ATTEMPTS,
) -> "AcquireResult":
    """Pull one artifact via RTR, retrying transient failures."""
    import time

    last_result: AcquireResult | None = None
    attempts = max(1, max_attempts)

    for attempt in range(1, attempts + 1):
        if attempt > 1:
            delay = ARTIFACT_RETRY_BASE_DELAY_SEC * attempt
            if on_progress:
                on_progress(
                    "retry",
                    f"{label}: retry {attempt}/{attempts} in {delay}s…",
                )
            time.sleep(delay)

        def attempt_progress(phase: str, message: str) -> None:
            if on_progress:
                prefix = f"{label}: "
                if attempt > 1:
                    prefix = f"{label} (attempt {attempt}/{attempts}): "
                on_progress(phase, f"{prefix}{message}")

        result = acquire_file_in_session(
            connector,
            session_id,
            remote_path,
            save_dir,
            on_progress=attempt_progress,
        )
        if result.success:
            return result

        last_result = result
        if attempt < attempts and _is_retryable_acquire_error(result.error):
            logger.warning(
                "Retryable acquire failure for %s (%s): %s",
                label,
                remote_path,
                result.error,
            )
            continue
        break

    assert last_result is not None
    if attempts > 1 and not last_result.success:
        last_result.error = f"Failed after {attempts} attempts: {last_result.error}"
    return last_result


def reconcile_stale_acquisition_job(job: AcquisitionJob) -> bool:
    """
    Mark jobs that were never picked up by Celery as failed.

    Returns True when the job row was updated.
    """
    from celery.result import AsyncResult

    if job.status != AcquisitionJob.STATUS_QUEUED or not job.celery_task_id:
        return False

    age_seconds = (timezone.now() - job.created_at).total_seconds()
    if age_seconds < STALE_QUEUED_JOB_SECONDS:
        return False

    result = AsyncResult(job.celery_task_id)
    if result.state != "PENDING":
        return False

    job.status = AcquisitionJob.STATUS_FAILED
    job.error = (
        "Acquisition job was never picked up by a background worker. "
        "Ensure the Celery worker is running (e.g. docker compose --profile dev up celery-dev)."
    )
    job.completed_at = timezone.now()
    job.save(update_fields=["status", "error", "completed_at"])

    AcquisitionArtifact.objects.filter(
        job=job,
        status=AcquisitionArtifact.STATUS_PENDING,
    ).update(
        status=AcquisitionArtifact.STATUS_FAILED,
        error="Job did not start (no Celery worker)",
        completed_at=timezone.now(),
    )
    logger.error("Marked stale acquisition job %s as failed (Celery PENDING)", job.id)
    return True


def _has_rtr_acquire_capability(integration: OrganizationFalconIntegration) -> bool:
    snapshot = integration.capabilities_snapshot or {}
    capabilities = snapshot.get("capabilities") or []
    return any(
        isinstance(item, dict) and item.get("id") == "rtr_acquire" and item.get("available")
        for item in capabilities
    )


def _build_connector(
    integration: OrganizationFalconIntegration,
) -> tuple[CrowdStrikeConnector | None, str | None]:
    try:
        secret = decrypt_secret(integration.client_secret_encrypted)
    except ValueError as exc:
        return None, str(exc)
    connector = CrowdStrikeConnector(
        integration.api_base_url.rstrip("/"),
        {"client_id": integration.client_id, "client_secret": secret},
    )
    return connector, None


def build_job_storage_folder(job_id: int) -> str:
    """Return a stable cloud-storage subfolder name for one acquisition job."""
    from django.utils import timezone

    stamp = timezone.now().strftime("%Y%m%d_%H%M%S")
    return f"job_{job_id}_{stamp}"


def acquisition_display_id(job_id: int) -> str:
    """Human-readable acquisition reference for UI and support."""
    return f"ACQ-{job_id:06d}"


def create_pending_offline_acquisition_job(
    system: System,
    *,
    upload_filename: str = "",
    initiated_by=None,
    celery_task_id: str = "",
    source: str = AcquisitionJob.SOURCE_OFFLINE,
) -> AcquisitionJob:
    """Create a running offline/intake acquisition job before scanner discovery (wizard confirm)."""
    label = upload_filename or "Offline collection upload"
    now = timezone.now()
    resolved_source = (
        source
        if source in (AcquisitionJob.SOURCE_OFFLINE, AcquisitionJob.SOURCE_CLOUD_INTAKE)
        else AcquisitionJob.SOURCE_OFFLINE
    )

    job = AcquisitionJob.objects.create(
        organization=system.organization,
        system=system,
        initiated_by=initiated_by,
        source=resolved_source,
        profile_id="",
        status=AcquisitionJob.STATUS_RUNNING,
        celery_task_id=celery_task_id or "",
        started_at=now,
        summary={
            "total": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "upload_filename": label,
            "phase": "discovering",
        },
    )
    job.storage_folder = build_job_storage_folder(job.id)
    job.save(update_fields=["storage_folder"])

    AcquisitionArtifact.objects.create(
        job=job,
        label=label,
        remote_path="",
        status=AcquisitionArtifact.STATUS_RUNNING,
        started_at=now,
    )
    return job


def populate_offline_acquisition_after_discovery(
    job: AcquisitionJob,
    system: System,
    discovered: list[dict],
    *,
    compressed_file=None,
    initiated_by=None,
) -> AcquisitionJob:
    """Replace placeholder artifacts after scanner discovery; upload zip to cloud."""
    import os

    label = (job.summary or {}).get("upload_filename") or "Offline collection upload"
    now = timezone.now()
    total = len(discovered) if discovered else 1

    job.artifacts.all().delete()
    if discovered:
        AcquisitionArtifact.objects.bulk_create(
            [
                AcquisitionArtifact(
                    job=job,
                    label=item["label"],
                    remote_path=item.get("remote_path", ""),
                    status=AcquisitionArtifact.STATUS_SUCCESS,
                    started_at=now,
                    completed_at=now,
                )
                for item in discovered
            ]
        )
    else:
        AcquisitionArtifact.objects.create(
            job=job,
            label=label,
            remote_path="",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            started_at=now,
            completed_at=now,
        )

    job.summary = {
        **(job.summary or {}),
        "total": total,
        "succeeded": total,
        "failed": 0,
        "skipped": 0,
        "upload_filename": label,
        "phase": "parsing",
    }
    job.status = AcquisitionJob.STATUS_COMPLETE
    job.completed_at = now
    job.save(update_fields=["summary", "status", "completed_at"])

    if compressed_file is not None and compressed_file.cloud_object_key:
        summary = dict(job.summary or {})
        summary["cloud_uploaded"] = True
        summary["cloud_object_key"] = compressed_file.cloud_object_key
        summary["cloud_upload_error"] = ""
        job.summary = summary
        job.save(update_fields=["summary"])
    elif compressed_file is not None and compressed_file.file:
        local_path = compressed_file.file.path
        if os.path.isfile(local_path):
            attach_offline_collection_cloud_upload(
                job,
                system,
                local_path=local_path,
                filename=label or os.path.basename(local_path),
                initiated_by=initiated_by,
            )
    return job


def create_edr_acquisition_job(
    system: System,
    *,
    profile_id: str | None = None,
    remote_paths: list[dict[str, str]] | None = None,
    initiated_by=None,
    provider: str = "",
    trigger: str | None = None,
    plan: dict | None = None,
    plan_steps: list | None = None,
    profile_name: str = "",
    selection_type: str = "",
) -> AcquisitionJob:
    """Create a queued EDR acquisition job with artifact rows."""
    artifacts_spec: list[tuple[str, str]] = []
    step_statuses: list[tuple[str, str]] = []

    if plan_steps is not None:
        for step in plan_steps:
            artifacts_spec.append((step.label, step.remote_path))
            step_statuses.append((step.status, step.reason))
    elif profile_id:
        profile = get_profile(profile_id)
        if not profile:
            raise ValueError(f"Unknown acquisition profile: {profile_id}")
        artifacts_spec = [(item.label, item.remote_path) for item in profile.artifacts]
    elif remote_paths:
        for entry in remote_paths:
            label = (entry.get("label") or entry.get("remote_path") or "").strip()
            path = (entry.get("remote_path") or "").strip()
            if path:
                artifacts_spec.append((label or path, path))
    else:
        raise ValueError("profile_id or remote_paths is required.")

    if not artifacts_spec:
        raise ValueError("No artifacts to acquire.")

    skipped_initial = sum(1 for status, _ in step_statuses if status != "ok")

    job = AcquisitionJob.objects.create(
        organization=system.organization,
        system=system,
        initiated_by=initiated_by,
        source=AcquisitionJob.SOURCE_EDR,
        provider=(provider or AcquisitionJob.PROVIDER_FALCON).strip().lower(),
        trigger=trigger or AcquisitionJob.TRIGGER_MANUAL,
        plan=plan or {},
        profile_id=profile_id or "",
        status=AcquisitionJob.STATUS_QUEUED,
        summary={
            "total": len(artifacts_spec),
            "succeeded": 0,
            "failed": 0,
            "skipped": skipped_initial,
            **({"profile_name": profile_name} if profile_name else {}),
            **({"selection_type": selection_type} if selection_type else {}),
            **(
                {"collection_notice": (plan or {}).get("notice")}
                if isinstance(plan, dict) and plan.get("notice")
                else {}
            ),
        },
    )
    artifact_rows: list[AcquisitionArtifact] = []
    for index, (label, path) in enumerate(artifacts_spec):
        status = AcquisitionArtifact.STATUS_PENDING
        error = ""
        if index < len(step_statuses):
            step_status, reason = step_statuses[index]
            if step_status != "ok":
                status = AcquisitionArtifact.STATUS_SKIPPED
                error = reason
        artifact_rows.append(
            AcquisitionArtifact(job=job, label=label, remote_path=path, status=status, error=error)
        )
    AcquisitionArtifact.objects.bulk_create(artifact_rows)
    job.storage_folder = build_job_storage_folder(job.id)
    job.save(update_fields=["storage_folder"])
    return job


def queue_acquisition_job(job_id: int):
    """Enqueue the Celery task that runs an Acquisition job."""
    from .tasks import run_acquisition_job

    try:
        async_result = run_acquisition_job.delay(job_id)
        return async_result.id
    except Exception:
        logger.exception("Could not queue acquisition job %s", job_id)
        raise


def create_offline_acquisition_job(
    system: System,
    *,
    initiated_by=None,
    upload_filename: str = "",
    discovered_artifacts: list[dict] | None = None,
) -> AcquisitionJob:
    """Record an offline evidence upload as an acquisition job for audit."""
    label = upload_filename or "Offline collection upload"
    artifacts = discovered_artifacts or []
    total = len(artifacts) if artifacts else 1
    now = timezone.now()

    job = AcquisitionJob.objects.create(
        organization=system.organization,
        system=system,
        initiated_by=initiated_by,
        source=AcquisitionJob.SOURCE_OFFLINE,
        profile_id="",
        status=AcquisitionJob.STATUS_COMPLETE,
        started_at=now,
        completed_at=now,
        summary={
            "total": total,
            "succeeded": total,
            "failed": 0,
            "skipped": 0,
            "upload_filename": label,
        },
    )
    job.storage_folder = build_job_storage_folder(job.id)
    job.save(update_fields=["storage_folder"])

    if artifacts:
        AcquisitionArtifact.objects.bulk_create(
            [
                AcquisitionArtifact(
                    job=job,
                    label=item["label"],
                    remote_path=item.get("remote_path", ""),
                    status=AcquisitionArtifact.STATUS_SUCCESS,
                    started_at=now,
                    completed_at=now,
                )
                for item in artifacts
            ]
        )
    else:
        AcquisitionArtifact.objects.create(
            job=job,
            label=label,
            remote_path="",
            status=AcquisitionArtifact.STATUS_SUCCESS,
            started_at=now,
            completed_at=now,
        )
    return job


def attach_offline_collection_cloud_upload(
    job: AcquisitionJob,
    system: System,
    *,
    local_path: str,
    filename: str,
    initiated_by=None,
) -> dict:
    """Upload offline evidence zip to org cloud storage and record status on the job."""
    from .storage_backends.upload import upload_offline_collection_zip

    cloud_fields = upload_offline_collection_zip(
        system,
        local_path=local_path,
        filename=filename,
        job=job,
        initiated_by=initiated_by,
        remote_path=filename,
    )

    summary = dict(job.summary or {})
    summary["cloud_uploaded"] = cloud_fields["cloud_uploaded"]
    summary["cloud_object_key"] = cloud_fields["cloud_object_key"]
    summary["cloud_upload_error"] = cloud_fields["cloud_upload_error"]
    if cloud_fields.get("acquisition_id"):
        summary["package_acquisition_id"] = cloud_fields["acquisition_id"]
    job.summary = summary
    job.save(update_fields=["summary"])
    return cloud_fields


def create_offline_acquisition_for_upload(
    system: System,
    *,
    compressed_file=None,
    upload_filename: str = "",
    initiated_by=None,
    discovered_artifacts: list[dict] | None = None,
) -> AcquisitionJob:
    """Create an offline acquisition job after evidence upload (wizard or direct)."""
    import os

    from .scanner_discovery import discover_scannable_artifacts
    from .tasks import _get_system_raw_folder

    label = upload_filename.strip()
    if not label and compressed_file is not None:
        if compressed_file.file and compressed_file.file.name:
            label = os.path.basename(compressed_file.file.name)
        elif compressed_file.cloud_object_key:
            label = os.path.basename(compressed_file.cloud_object_key)

    raw_folder = _get_system_raw_folder(system)
    discovered = (
        discovered_artifacts
        if discovered_artifacts is not None
        else (discover_scannable_artifacts(raw_folder) if os.path.isdir(raw_folder) else [])
    )

    job = create_offline_acquisition_job(
        system,
        initiated_by=initiated_by,
        upload_filename=label,
        discovered_artifacts=discovered,
    )

    if compressed_file is not None and compressed_file.cloud_object_key:
        summary = dict(job.summary or {})
        summary["cloud_uploaded"] = True
        summary["cloud_object_key"] = compressed_file.cloud_object_key
        summary["cloud_upload_error"] = ""
        job.summary = summary
        job.save(update_fields=["summary"])
    elif compressed_file is not None and compressed_file.file:
        local_path = compressed_file.file.path
        if os.path.isfile(local_path):
            attach_offline_collection_cloud_upload(
                job,
                system,
                local_path=local_path,
                filename=label or os.path.basename(local_path),
                initiated_by=initiated_by,
            )
    if discovered:
        summary = dict(job.summary or {})
        summary["phase"] = "parsing"
        job.summary = summary
        job.save(update_fields=["summary"])
    return job


def execute_acquisition_job(
    job_id: int,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """Run all pending artifacts for an EDR acquisition job."""
    job = (
        AcquisitionJob.objects.select_related("system", "organization", "initiated_by")
        .prefetch_related("artifacts")
        .filter(id=job_id)
        .first()
    )
    if not job:
        return {"success": False, "error": "Acquisition job not found."}

    if job.source != AcquisitionJob.SOURCE_EDR:
        return {"success": False, "error": "Only EDR jobs can be executed by this task."}

    system = job.system
    meta = system.system_metadata or {}
    device_id = (meta.get("edr_system_id") or "").strip()
    if not device_id:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "System has no Falcon device ID."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "error": job.error}

    online_state = (meta.get("edr_online_state") or "").strip().lower()
    if online_state and online_state != "online":
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = f"Host is not online (state: {online_state or 'unknown'})."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "error": job.error}

    integration = OrganizationFalconIntegration.objects.filter(
        organization=system.organization
    ).first()
    if not integration:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "CrowdStrike Falcon is not configured."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "error": job.error}

    if not _has_rtr_acquire_capability(integration):
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = (
            "Falcon API client lacks Real Time Response permissions (rtr_acquire). "
            "Verify integration capabilities and try again."
        )
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "error": job.error}

    connector, connector_err = _build_connector(integration)
    if not connector:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = connector_err or "Could not initialize Falcon connector."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return {"success": False, "error": job.error}

    artifacts = list(job.artifacts.order_by("id"))
    total = len(artifacts)
    succeeded = 0
    failed = 0

    job.status = AcquisitionJob.STATUS_RUNNING
    job.started_at = timezone.now()
    job.save(update_fields=["status", "started_at"])

    save_dir = ensure_acquisitions_dir(system)
    session_id: str | None = None

    def progress(
        phase: str, message: str, current: int | None = None, count: int | None = None
    ) -> None:
        if on_progress:
            on_progress(phase, message, current, count)

    try:
        progress("connecting", "Initializing Falcon RTR session", 0, total)
        session_id, err = connector.init_rtr_session(device_id)
        if err or not session_id:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = err or "Could not initialize RTR session."
            job.completed_at = timezone.now()
            job.save(update_fields=["status", "error", "completed_at"])
            return {"success": False, "error": job.error}

        for index, artifact in enumerate(artifacts, start=1):
            artifact.status = AcquisitionArtifact.STATUS_RUNNING
            artifact.started_at = timezone.now()
            artifact.save(update_fields=["status", "started_at"])

            progress(
                "artifact",
                f"Acquiring {artifact.label}",
                index,
                total,
            )

            def artifact_progress(phase: str, message: str) -> None:
                progress(phase, message, index, total)

            result = _acquire_artifact_with_retries(
                connector,
                session_id,
                artifact.remote_path,
                save_dir,
                label=artifact.label,
                on_progress=artifact_progress,
            )

            artifact.completed_at = timezone.now()

            if result.success:
                from .storage_backends.upload import persist_and_upload_acquisition

                cloud_fields = persist_and_upload_acquisition(
                    system,
                    remote_path=result.remote_path,
                    saved_path=result.saved_path,
                    saved_filename=result.saved_filename,
                    sha256=result.sha256,
                    size_bytes=result.size_bytes,
                    edr_provider="falcon",
                    on_progress=lambda phase, message: progress(phase, message, index, total),
                    job=job,
                    initiated_by=job.initiated_by,
                    status=SystemAcquisition.STATUS_SUCCESS,
                )
                acquisition = SystemAcquisition.objects.get(id=cloud_fields["acquisition_id"])
                artifact.system_acquisition = acquisition
                artifact.status = AcquisitionArtifact.STATUS_SUCCESS
                artifact.save(update_fields=["status", "completed_at", "system_acquisition"])
                succeeded += 1
            else:
                SystemAcquisition.objects.create(
                    system=system,
                    organization=system.organization,
                    job=job,
                    initiated_by=job.initiated_by,
                    remote_path=artifact.remote_path,
                    local_filename=result.saved_filename or "",
                    local_path=result.saved_path or "",
                    sha256=result.sha256 or "",
                    size_bytes=result.size_bytes or 0,
                    status=SystemAcquisition.STATUS_FAILED,
                    error=result.error or "Acquisition failed.",
                )
                artifact.status = AcquisitionArtifact.STATUS_FAILED
                artifact.error = result.error or "Acquisition failed."
                artifact.save(update_fields=["status", "error", "completed_at"])
                failed += 1

    finally:
        if session_id:
            connector.rtr_delete_session(session_id)

    summary = {"total": total, "succeeded": succeeded, "failed": failed, "skipped": 0}
    job.summary = summary
    job.completed_at = timezone.now()

    if failed == 0:
        job.status = AcquisitionJob.STATUS_COMPLETE
    elif succeeded == 0:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "All artifacts failed to acquire."
    else:
        job.status = AcquisitionJob.STATUS_PARTIAL

    job.save(update_fields=["status", "summary", "completed_at", "error"])

    parse_task_id = None
    if succeeded > 0:
        from .registry_staging import stage_edr_job_to_raw
        from .tasks import scan_and_parse_system_task

        staging = stage_edr_job_to_raw(job, system)
        summary = dict(job.summary or {})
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
