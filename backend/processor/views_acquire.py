"""DRF views for Falcon RTR file acquisition."""

from __future__ import annotations

import logging
import os
from datetime import datetime

from celery.result import AsyncResult
from django.conf import settings
from django.core.cache import cache
from django.http import FileResponse
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from .acquisition_job_service import acquisition_display_id
from .falcon_acquire import (
    ensure_acquisitions_dir,
    get_system_acquisitions_dir,
    validate_remote_path,
)
from .models import (
    AcquisitionArtifact,
    AcquisitionJob,
    CompressedFile,
    Organization,
    OrganizationFalconIntegration,
    System,
    SystemAcquisition,
)
from .tenant_permissions import (
    check_org_access,
    check_system_access,
    is_staff_user,
    user_can_access_system,
)

logger = logging.getLogger(__name__)


def _public_job_summary(summary: dict | None) -> dict:
    if not isinstance(summary, dict):
        return {}
    payload = dict(summary)
    payload.pop("s1_fetch_secrets", None)
    return payload


def _public_job_plan(plan: dict | None) -> dict:
    if not isinstance(plan, dict):
        return {}
    return dict(plan)


def _provider_label(provider: str | None) -> str:
    mapping = {
        AcquisitionJob.PROVIDER_FALCON: "CrowdStrike Falcon",
        AcquisitionJob.PROVIDER_VELOCIRAPTOR: "Velociraptor",
        AcquisitionJob.PROVIDER_SENTINELONE: "SentinelOne",
        AcquisitionJob.PROVIDER_OFFLINE: "Offline",
    }
    if not provider:
        return ""
    return mapping.get(provider, provider.replace("_", " ").title())


def _job_can_cancel(job: AcquisitionJob) -> bool:
    if job.provider != AcquisitionJob.PROVIDER_VELOCIRAPTOR:
        return False
    if job.status not in (
        AcquisitionJob.STATUS_QUEUED,
        AcquisitionJob.STATUS_RUNNING,
    ):
        return False
    summary = job.summary if isinstance(job.summary, dict) else {}
    if summary.get("flow_state") == "finished":
        return False
    if summary.get("phase") == "importing":
        return False
    return True


class _UnlinkOnClose:
    """File-like wrapper that deletes a temp download after the response finishes."""

    def __init__(self, path: str):
        self._path = path
        self._handle = open(path, "rb")

    def read(self, size: int = -1):
        return self._handle.read(size)

    def seek(self, *args, **kwargs):
        return self._handle.seek(*args, **kwargs)

    def tell(self):
        return self._handle.tell()

    def close(self):
        try:
            self._handle.close()
        finally:
            try:
                os.unlink(self._path)
            except OSError:
                logger.warning("Could not remove download temp file")

    def __iter__(self):
        return iter(self._handle)


def _user_can_view_acquisition_job(user, job: AcquisitionJob) -> bool:
    if is_staff_user(user):
        return True
    if job.initiated_by_id is None:
        return False
    return job.initiated_by_id == user.id


def _filter_acquisition_jobs_for_user(qs, user):
    if is_staff_user(user):
        return qs
    return qs.filter(initiated_by=user)


def _acquisition_job_access_denied_response() -> Response:
    return Response(
        {"error": "Acquisition job not found"},
        status=status.HTTP_404_NOT_FOUND,
    )


_ACQUIRE_TASK_CACHE_PREFIX = "acquire_task_system:"
_ACQUIRE_TASK_USER_CACHE_PREFIX = "acquire_task_user:"
_ACQUIRE_TASK_CACHE_TTL_SECONDS = 86_400


def _bind_acquire_task_to_system(task_id: str, system_id: int) -> None:
    cache.set(
        f"{_ACQUIRE_TASK_CACHE_PREFIX}{task_id}",
        int(system_id),
        timeout=_ACQUIRE_TASK_CACHE_TTL_SECONDS,
    )


def _bind_acquire_task_to_user(task_id: str, user_id: int) -> None:
    cache.set(
        f"{_ACQUIRE_TASK_USER_CACHE_PREFIX}{task_id}",
        int(user_id),
        timeout=_ACQUIRE_TASK_CACHE_TTL_SECONDS,
    )


def _acquire_task_owned_by_system(task_id: str, system_id: int) -> bool:
    owner = cache.get(f"{_ACQUIRE_TASK_CACHE_PREFIX}{task_id}")
    if owner is None:
        return False
    try:
        return int(owner) == int(system_id)
    except (TypeError, ValueError):
        return False


def _acquire_task_owned_by_user(task_id: str, user_id: int) -> bool:
    owner = cache.get(f"{_ACQUIRE_TASK_USER_CACHE_PREFIX}{task_id}")
    if owner is None:
        return False
    try:
        return int(owner) == int(user_id)
    except (TypeError, ValueError):
        return False


def _validate_acquire_system(system: System, remote_path: str) -> Response | None:
    """Return a DRF error Response if acquire preconditions fail, else None."""
    path_err = validate_remote_path(remote_path)
    if path_err:
        return Response({"error": path_err}, status=status.HTTP_400_BAD_REQUEST)

    meta = system.system_metadata or {}
    device_id = (meta.get("edr_system_id") or "").strip()
    if not device_id:
        return Response(
            {"error": ("This system has no Falcon device ID. Sync hosts from Falcon first.")},
            status=status.HTTP_400_BAD_REQUEST,
        )

    online_state = (meta.get("edr_online_state") or "").strip().lower()
    if online_state and online_state != "online":
        return Response(
            {
                "error": (
                    f"Host is not online (state: {online_state or 'unknown'}). "
                    "The endpoint must be online for RTR file acquisition."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not OrganizationFalconIntegration.objects.filter(organization=system.organization).exists():
        return Response(
            {"error": "CrowdStrike Falcon is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not system.folder_path:
        return Response(
            {"error": "System has no on-disk folder. Re-sync or recreate the system."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    return None


def _format_celery_failure(error: object) -> str:
    """Turn Celery/backend exceptions into user-facing acquire errors."""
    text = str(error or "").strip()
    if not text:
        return "Acquisition failed."
    if text.startswith("processor.tasks.") or "NotRegistered" in text:
        return (
            "Background worker does not have the acquire task loaded. "
            "Restart the Celery worker, then try again."
        )
    return text


def _user_display(user) -> str | None:
    if not user:
        return None
    full = user.get_full_name().strip()
    return full or user.username


_UNSET_STORAGE = object()


def _attach_cloud_storage_location(
    payload: dict,
    organization: Organization,
    object_key: str | None,
    *,
    storage: object = _UNSET_STORAGE,
) -> None:
    if not object_key:
        return
    from .storage_backends.cloud_object_location import describe_cloud_object_location

    if storage is _UNSET_STORAGE:
        location = describe_cloud_object_location(organization, object_key)
    else:
        location = describe_cloud_object_location(organization, object_key, storage=storage)
    if location:
        payload["cloud_storage_location"] = location


def _serialize_artifact(
    artifact: AcquisitionArtifact,
    *,
    job: AcquisitionJob | None = None,
    parse_enrichment: dict | None = None,
    org_storage: object = _UNSET_STORAGE,
) -> dict:
    acquisition = artifact.system_acquisition
    payload = {
        "id": artifact.id,
        "label": artifact.label,
        "remote_path": artifact.remote_path,
        "status": artifact.status,
        "error": artifact.error or None,
        "started_at": artifact.started_at.isoformat() if artifact.started_at else None,
        "completed_at": artifact.completed_at.isoformat() if artifact.completed_at else None,
        "acquisition_id": acquisition.id if acquisition else None,
        "local_filename": acquisition.local_filename if acquisition else None,
        "cloud_uploaded": acquisition.cloud_uploaded if acquisition else False,
        "cloud_object_key": (acquisition.cloud_object_key or None) if acquisition else None,
        "cloud_upload_error": (acquisition.cloud_upload_error or None) if acquisition else None,
    }
    if acquisition and acquisition.cloud_object_key and job is not None:
        _attach_cloud_storage_location(
            payload,
            job.organization,
            acquisition.cloud_object_key,
            storage=org_storage,
        )
    if parse_enrichment:
        payload.update(parse_enrichment)
    elif job is not None:
        from .acquisition_parse_summary import (
            enrich_artifact_payload,
            load_processed_files_for_system,
        )

        files = load_processed_files_for_system(job.system_id)
        payload.update(enrich_artifact_payload(artifact, job, files))
    return payload


def _serialize_job(
    job: AcquisitionJob,
    *,
    include_artifacts: bool = False,
    processed_files: list | None = None,
    is_most_recent_completed: bool = False,
    artifact_parse_by_id: dict | None = None,
    job_parse_fields: dict | None = None,
) -> dict:
    initiated_by = job.initiated_by
    system = job.system if hasattr(job, "system") else None
    payload = {
        "id": job.id,
        "acquisition_display_id": acquisition_display_id(job.id),
        "system_id": job.system_id,
        "organization_id": job.organization_id,
        "system_name": system.name if system else None,
        "system_hostname": (system.hostname or system.name) if system else None,
        "source": job.source,
        "provider": job.provider or None,
        "provenance_server": job.provenance_server or None,
        "provenance_client_id": job.provenance_client_id or None,
        "provenance_flow_id": job.provenance_flow_id or None,
        "provenance_artifacts": job.provenance_artifacts or [],
        "provenance_collected_at": (
            job.provenance_collected_at.isoformat() if job.provenance_collected_at else None
        ),
        "profile_id": job.profile_id or None,
        "status": job.status,
        "celery_task_id": job.celery_task_id or None,
        "storage_folder": job.storage_folder or None,
        "summary": _public_job_summary(job.summary),
        "plan": _public_job_plan(job.plan),
        "error": job.error or None,
        "initiated_by": initiated_by.id if initiated_by else None,
        "initiated_by_display": _user_display(initiated_by),
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "created_at": job.created_at.isoformat(),
        "can_cancel": _job_can_cancel(job),
        "provider_label": _provider_label(job.provider),
    }
    from .acquisition_parse_summary import enrich_job_payload

    fields = (
        dict(job_parse_fields)
        if job_parse_fields is not None
        else enrich_job_payload(
            job,
            include_artifacts=include_artifacts,
            processed_files=processed_files,
            is_most_recent_completed=is_most_recent_completed,
        )
    )
    artifact_map = artifact_parse_by_id
    if include_artifacts and artifact_map is None:
        artifact_map = fields.pop("artifact_parse_by_id", {})
    else:
        fields.pop("artifact_parse_by_id", None)
    payload.update(
        {
            key: fields[key]
            for key in (
                "acquisition_progress_percent",
                "parse_progress_percent",
                "parse_status",
                "parse_summary",
            )
            if key in fields
        }
    )
    if include_artifacts and "parse_by_type" in fields:
        payload["parse_by_type"] = fields["parse_by_type"]
    artifact_rows: list[AcquisitionArtifact] | None = None

    def get_artifact_rows() -> list[AcquisitionArtifact]:
        nonlocal artifact_rows
        if artifact_rows is None:
            artifact_rows = sorted(job.artifacts.all(), key=lambda a: a.id)
        return artifact_rows

    org_storage: object = _UNSET_STORAGE

    def get_org_storage() -> object:
        nonlocal org_storage
        if org_storage is _UNSET_STORAGE:
            from .storage_backends.resolver import get_storage_record_for_organization

            org_storage = get_storage_record_for_organization(job.organization)
        return org_storage

    if job.source == AcquisitionJob.SOURCE_OFFLINE:
        summary = job.summary or {}
        upload_label = summary.get("upload_filename")
        if not upload_label:
            rows = get_artifact_rows()
            fallback = rows[0] if rows else None
            if fallback and not fallback.remote_path:
                upload_label = fallback.label
        if upload_label:
            payload["offline_upload_label"] = upload_label
        if "cloud_uploaded" in summary:
            payload["cloud_uploaded"] = bool(summary.get("cloud_uploaded"))
            payload["cloud_object_key"] = summary.get("cloud_object_key")
            payload["cloud_upload_error"] = summary.get("cloud_upload_error")
            if summary.get("cloud_object_key"):
                _attach_cloud_storage_location(
                    payload,
                    job.organization,
                    summary.get("cloud_object_key"),
                    storage=get_org_storage(),
                )
    if include_artifacts:
        rows = get_artifact_rows()
        has_artifact_cloud_key = any(
            artifact.system_acquisition and artifact.system_acquisition.cloud_object_key
            for artifact in rows
        )
        resolved_org_storage = get_org_storage() if has_artifact_cloud_key else _UNSET_STORAGE
        payload["artifacts"] = [
            _serialize_artifact(
                artifact,
                job=job,
                parse_enrichment=(artifact_map or {}).get(artifact.id),
                org_storage=resolved_org_storage,
            )
            for artifact in rows
        ]
    return payload


def _serialize_jobs_batch(
    jobs: list[AcquisitionJob],
    *,
    include_artifacts: bool,
) -> list[dict]:
    """Serialize jobs with one ProcessedFile query per system (not per job)."""
    if not jobs:
        return []
    from .acquisition_parse_summary import (
        enrich_job_payload,
        load_processed_files_for_system,
        most_recent_completed_job_id,
        reconcile_parsing_state_for_read,
    )

    by_system: dict[int, list[AcquisitionJob]] = {}
    for job in jobs:
        by_system.setdefault(job.system_id, []).append(job)

    for system_id in by_system:
        reconcile_parsing_state_for_read(system_id)

    processed_by_system = {
        system_id: load_processed_files_for_system(system_id) for system_id in by_system
    }
    recent_completed_by_system = {
        system_id: most_recent_completed_job_id(system_jobs)
        for system_id, system_jobs in by_system.items()
    }

    return [
        _serialize_job(
            job,
            include_artifacts=include_artifacts,
            processed_files=processed_by_system[job.system_id],
            is_most_recent_completed=job.id == recent_completed_by_system[job.system_id],
            job_parse_fields=enrich_job_payload(
                job,
                include_artifacts=include_artifacts,
                processed_files=processed_by_system[job.system_id],
                is_most_recent_completed=job.id == recent_completed_by_system[job.system_id],
            ),
        )
        for job in jobs
    ]


def _serialize_jobs_for_system(
    jobs: list[AcquisitionJob],
    *,
    include_artifacts: bool,
) -> list[dict]:
    return _serialize_jobs_batch(jobs, include_artifacts=include_artifacts)


def _serialize_single_job(job: AcquisitionJob, *, include_artifacts: bool = True) -> dict:
    from .acquisition_parse_summary import (
        enrich_job_payload,
        load_processed_files_for_system,
        most_recent_completed_job_id,
        reconcile_parsing_state_for_read,
    )

    reconcile_parsing_state_for_read(job.system_id)
    recent_jobs = list(
        AcquisitionJob.objects.filter(system_id=job.system_id).order_by("-created_at")[:50]
    )
    recent_id = most_recent_completed_job_id(recent_jobs)
    processed_files = load_processed_files_for_system(job.system_id)
    job_parse_fields = enrich_job_payload(
        job,
        include_artifacts=include_artifacts,
        processed_files=processed_files,
        is_most_recent_completed=job.id == recent_id,
    )
    return _serialize_job(
        job,
        include_artifacts=include_artifacts,
        processed_files=processed_files,
        is_most_recent_completed=job.id == recent_id,
        job_parse_fields=job_parse_fields,
    )


def _fetch_job_queryset():
    return AcquisitionJob.objects.select_related(
        "initiated_by", "system", "organization"
    ).prefetch_related("artifacts__system_acquisition")


def _get_job_or_404(
    *, job_id: int, system_id: int | None = None, organization_id: int | None = None
):
    qs = _fetch_job_queryset().filter(id=job_id)
    if system_id is not None:
        qs = qs.filter(system_id=system_id)
    if organization_id is not None:
        qs = qs.filter(organization_id=organization_id)
    try:
        return qs.get()
    except AcquisitionJob.DoesNotExist:
        return None


def _validate_edr_job_system(system: System) -> Response | None:
    """Return a DRF error Response if EDR job preconditions fail, else None."""
    meta = system.system_metadata or {}
    device_id = (meta.get("edr_system_id") or "").strip()
    if not device_id:
        return Response(
            {"error": ("This system has no Falcon device ID. Sync hosts from Falcon first.")},
            status=status.HTTP_400_BAD_REQUEST,
        )

    online_state = (meta.get("edr_online_state") or "").strip().lower()
    if online_state and online_state != "online":
        return Response(
            {
                "error": (
                    f"Host is not online (state: {online_state or 'unknown'}). "
                    "The endpoint must be online for RTR file acquisition."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not OrganizationFalconIntegration.objects.filter(organization=system.organization).exists():
        return Response(
            {"error": "CrowdStrike Falcon is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not system.folder_path:
        return Response(
            {"error": "System has no on-disk folder. Re-sync or recreate the system."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    return None


def _queue_acquisition_job(job_id: int):
    """Enqueue Celery acquisition job task (always async)."""
    from .acquisition_job_service import queue_acquisition_job

    return queue_acquisition_job(job_id)


def _cloud_fields_from_payload(payload: dict) -> dict:
    """Extract cloud upload fields from an acquire task payload."""
    return {
        "cloud_uploaded": bool(payload.get("cloud_uploaded")),
        "cloud_object_key": payload.get("cloud_object_key"),
        "cloud_upload_error": payload.get("cloud_upload_error"),
        "acquisition_id": payload.get("acquisition_id"),
    }


def _queue_acquire_task(system_id: int, remote_path: str, *, initiated_by_user_id: int):
    """
    Enqueue Celery acquire task.

    In DEBUG, run synchronously in the Django process so local testing does not
    depend on a restarted Celery worker knowing about acquire_falcon_file.
    """
    from .tasks import acquire_falcon_file

    if settings.DEBUG:
        async_result = acquire_falcon_file.apply(args=[system_id, remote_path])
        _bind_acquire_task_to_system(async_result.id, system_id)
        _bind_acquire_task_to_user(async_result.id, initiated_by_user_id)
        return async_result.id, True, async_result.result

    try:
        async_result = acquire_falcon_file.delay(system_id, remote_path)
        _bind_acquire_task_to_system(async_result.id, system_id)
        _bind_acquire_task_to_user(async_result.id, initiated_by_user_id)
        return async_result.id, False, None
    except Exception as exc:
        logger.warning("Could not queue Falcon acquire for system %s: %s", system_id, exc)
        raise


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_acquire_file(request, system_id):
    """
    POST /api/systems/{id}/acquire/
    Body: { "file_path": "C:\\\\Windows\\\\..." }
    """
    if denied := check_system_access(request, system_id, "system_acquire_file"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    remote_path = (request.data.get("file_path") or request.data.get("remote_path") or "").strip()
    validation_error = _validate_acquire_system(system, remote_path)
    if validation_error:
        return validation_error

    ensure_acquisitions_dir(system)

    try:
        task_id, ran_sync, sync_payload = _queue_acquire_task(
            system.id, remote_path, initiated_by_user_id=request.user.id
        )
    except Exception as exc:
        logger.exception("Failed to start Falcon acquire for system %s", system_id)
        return Response(
            {"error": f"Could not start acquisition task: {exc}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    if ran_sync and isinstance(sync_payload, dict):
        if sync_payload.get("success"):
            return Response(
                {
                    "task_id": task_id,
                    "status": "complete",
                    "message": sync_payload.get("message", "Acquisition complete."),
                    "saved_path": sync_payload.get("saved_path"),
                    "saved_filename": sync_payload.get("saved_filename"),
                    "extracted_files": sync_payload.get("extracted_files"),
                    "size_bytes": sync_payload.get("size_bytes"),
                    "remote_path": sync_payload.get("remote_path"),
                    **_cloud_fields_from_payload(sync_payload),
                },
                status=status.HTTP_200_OK,
            )
        return Response(
            {
                "task_id": task_id,
                "status": "failed",
                "error": sync_payload.get("error", "Acquisition failed."),
            },
            status=status.HTTP_200_OK,
        )

    return Response(
        {
            "task_id": task_id,
            "status": "queued",
            "message": "Acquisition started.",
        },
        status=status.HTTP_202_ACCEPTED,
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_acquire_status(request, system_id, task_id):
    """GET /api/systems/{id}/acquire/{task_id}/ — poll Celery task progress."""
    if denied := check_system_access(request, system_id, "system_acquire_status"):
        return denied
    try:
        System.objects.get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if not _acquire_task_owned_by_system(task_id, system_id):
        return Response(
            {"error": "Acquisition task not found for this system"},
            status=status.HTTP_404_NOT_FOUND,
        )
    if not is_staff_user(request.user) and not _acquire_task_owned_by_user(
        task_id, request.user.id
    ):
        return Response(
            {"error": "Acquisition task not found for this system"},
            status=status.HTTP_404_NOT_FOUND,
        )

    result = AsyncResult(task_id)
    if result.state == "PENDING":
        return Response({"status": "queued", "state": result.state, "message": "Queued"})
    if result.state == "PROGRESS":
        meta = result.info or {}
        return Response(
            {
                "status": meta.get("phase", "running"),
                "state": result.state,
                "message": meta.get("message", ""),
            }
        )
    if result.state == "SUCCESS":
        payload = result.result or {}
        if payload.get("success"):
            return Response(
                {
                    "status": "complete",
                    "state": result.state,
                    "message": payload.get("message", "Acquisition complete."),
                    "saved_path": payload.get("saved_path"),
                    "saved_filename": payload.get("saved_filename"),
                    "extracted_files": payload.get("extracted_files"),
                    "size_bytes": payload.get("size_bytes"),
                    "remote_path": payload.get("remote_path"),
                    **_cloud_fields_from_payload(payload),
                }
            )
        return Response(
            {
                "status": "failed",
                "state": result.state,
                "error": payload.get("error", "Acquisition failed."),
            },
            status=status.HTTP_200_OK,
        )
    if result.state == "FAILURE":
        err = _format_celery_failure(result.result)
        if isinstance(result.info, dict):
            err = result.info.get("error") or err
        return Response(
            {"status": "failed", "state": result.state, "error": err},
            status=status.HTTP_200_OK,
        )
    return Response({"status": result.state.lower(), "state": result.state, "message": "Working…"})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_acquisitions_list(request, system_id):
    """GET /api/systems/{id}/acquisitions/ — list acquisition archives."""
    if denied := check_system_access(request, system_id, "system_acquisitions_list"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    files = []
    tracked_names = set()

    for acquisition in SystemAcquisition.objects.filter(system=system).order_by("-created_at"):
        tracked_names.add(acquisition.local_filename)
        files.append(
            {
                "name": acquisition.local_filename,
                "size_bytes": acquisition.size_bytes,
                "modified_at": acquisition.created_at.isoformat(),
                "remote_path": acquisition.remote_path,
                "cloud_uploaded": acquisition.cloud_uploaded,
                "cloud_object_key": acquisition.cloud_object_key or None,
                "cloud_upload_error": acquisition.cloud_upload_error or None,
                "storage_provider": acquisition.storage_provider or None,
                "storage_bucket": acquisition.storage_bucket or None,
                "sha256": acquisition.sha256 or None,
                "acquisition_id": acquisition.id,
            }
        )

    folder = get_system_acquisitions_dir(system)
    if os.path.isdir(folder):
        for name in sorted(os.listdir(folder)):
            if name in tracked_names:
                continue
            full = os.path.join(folder, name)
            if not os.path.isfile(full):
                continue
            stat = os.stat(full)
            files.append(
                {
                    "name": name,
                    "size_bytes": stat.st_size,
                    "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    "remote_path": None,
                    "cloud_uploaded": False,
                    "cloud_object_key": None,
                    "cloud_upload_error": None,
                    "acquisition_id": None,
                }
            )

    return Response({"files": files})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_acquisition_download(request, system_id, acquisition_id):
    """Download an acquisition using the recorded bucket, not today's resolver (AC 29)."""
    if denied := check_system_access(request, system_id, "system_acquisition_download"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)
    acquisition = SystemAcquisition.objects.filter(id=acquisition_id, system=system).first()
    if not acquisition:
        return Response({"error": "Acquisition not found"}, status=status.HTTP_404_NOT_FOUND)

    filename = acquisition.local_filename or os.path.basename(
        (acquisition.cloud_object_key or acquisition.local_path or "download").replace("\\", "/")
    )

    if acquisition.cloud_object_key and acquisition.storage_provider and acquisition.storage_bucket:
        import tempfile

        from .edr_connectors.velociraptor.import_storage import (
            download_recorded_object_to_path,
        )
        from .storage_backends.resolver import StorageNotConfiguredError

        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=f"_{filename}")
        tmp.close()
        try:
            download_recorded_object_to_path(acquisition, tmp.name)
        except StorageNotConfiguredError as exc:
            os.unlink(tmp.name)
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        except Exception:
            os.unlink(tmp.name)
            logger.exception("Recorded-location download failed for acquisition %s", acquisition.id)
            return Response(
                {"error": "Could not download this file from recorded storage."},
                status=status.HTTP_502_BAD_GATEWAY,
            )
        response = FileResponse(_UnlinkOnClose(tmp.name), as_attachment=True, filename=filename)
        return response

    if acquisition.local_path and os.path.isfile(acquisition.local_path):
        handle = open(acquisition.local_path, "rb")
        return FileResponse(handle, as_attachment=True, filename=filename)

    return Response(
        {"error": "This file is not available for download."},
        status=status.HTTP_404_NOT_FOUND,
    )


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def acquisition_profiles_list(request):
    """GET /api/acquisition-profiles/?os=windows — built-in and org custom acquisition profiles."""
    from .acquisition_profiles import list_profiles, profile_to_dict
    from .collection_profiles import VALID_OS, _normalize_os, custom_profile_to_acquisition_dict
    from .models import CollectionProfile
    from .tenant_permissions import get_user_organization_id

    os_filter = (request.query_params.get("os") or "").strip() or None
    profiles = [
        {**profile_to_dict(profile), "source": "builtin"} for profile in list_profiles(os_filter)
    ]

    org_id = get_user_organization_id(request.user)
    if org_id is not None:
        qs = CollectionProfile.objects.filter(organization_id=org_id, archived=False)
        if os_filter:
            normalized = _normalize_os(os_filter)
            if normalized in VALID_OS:
                qs = qs.filter(os=normalized)
        profiles.extend(custom_profile_to_acquisition_dict(row) for row in qs)

    return Response({"profiles": profiles})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def artifact_catalog_list(request):
    """GET /api/artifact-catalog/?os=windows — read-only canonical artifact catalog."""
    from .artifact_catalog import catalog_to_dict, list_catalog, list_catalog_categories

    os_filter = (request.query_params.get("os") or "").strip() or None
    artifacts = [catalog_to_dict(item) for item in list_catalog(os_filter)]
    return Response({"categories": list_catalog_categories(), "artifacts": artifacts})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_acquisition_hosts(request, organization_id):
    """GET /api/organizations/{id}/acquisition-hosts/ — EDR-synced systems for wizard."""
    if denied := check_org_access(request, organization_id, "organization_acquisition_hosts"):
        return denied
    try:
        organization = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    hosts = []
    for system in System.objects.filter(organization=organization).order_by("name"):
        meta = system.system_metadata or {}
        if system.system_info_source != "edr_api" and not meta.get("edr_system_id"):
            continue
        hosts.append(
            {
                "id": system.id,
                "name": system.name,
                "hostname": system.hostname or system.name,
                "os": system.os,
                "os_display_name": system.os_display_name or "",
                "ip_address": str(system.ip_address) if system.ip_address else None,
                "edr_platform": meta.get("edr_platform"),
                "edr_online_state": meta.get("edr_online_state") or "unknown",
                "edr_status": meta.get("edr_status"),
                "last_edr_sync": meta.get("last_edr_sync"),
            }
        )

    return Response({"hosts": hosts})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def organization_acquisition_jobs(request, organization_id):
    """GET /api/organizations/{id}/acquisition-jobs/ — list jobs, optional ?active=1."""
    if denied := check_org_access(request, organization_id, "organization_acquisition_jobs"):
        return denied
    try:
        organization = Organization.objects.get(id=organization_id)
    except Organization.DoesNotExist:
        return Response({"error": "Organization not found"}, status=status.HTTP_404_NOT_FOUND)

    active_only = (request.query_params.get("active") or "").lower() in ("1", "true", "yes")
    jobs = _filter_acquisition_jobs_for_user(
        _fetch_job_queryset().filter(organization=organization).order_by("-created_at"),
        request.user,
    )
    if active_only:
        jobs = jobs.filter(status__in=[AcquisitionJob.STATUS_QUEUED, AcquisitionJob.STATUS_RUNNING])
    else:
        jobs = jobs[:50]

    job_list = list(jobs)
    from .acquisition_job_service import reconcile_stale_acquisition_job

    for job in job_list:
        reconcile_stale_acquisition_job(job)

    if active_only:
        job_list = [
            job
            for job in job_list
            if job.status in (AcquisitionJob.STATUS_QUEUED, AcquisitionJob.STATUS_RUNNING)
        ]

    return Response({"jobs": _serialize_jobs_batch(job_list, include_artifacts=True)})


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_collection_capabilities(request, system_id):
    """GET /api/systems/{id}/collection-capabilities/ — per-EDR profile support matrix."""
    if not is_staff_user(request.user) and not user_can_access_system(request.user, int(system_id)):
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    from .edr_collection.capabilities import build_system_collection_capabilities

    return Response(build_system_collection_capabilities(system))


def _collection_selection_from_mapping(
    data: dict,
    *,
    from_query: bool,
) -> tuple[str | None, list | None, list | None, list | None]:
    """Extract profile_id / artifact_ids / custom_paths / remote_paths from query or JSON body."""
    if from_query:
        profile_id = (data.get("profile_id") or "").strip() or None
        artifact_ids = data.get("artifact_ids")
        custom_paths = data.get("custom_paths")
        remote_paths = data.get("remote_paths")
        if artifact_ids is not None and isinstance(artifact_ids, str):
            artifact_ids = [item.strip() for item in artifact_ids.split(",") if item.strip()]
        return profile_id, artifact_ids, custom_paths, remote_paths

    profile_id = (data.get("profile_id") or "").strip() or None
    artifact_ids = data.get("artifact_ids")
    custom_paths = data.get("custom_paths")
    remote_paths = data.get("remote_paths")
    return profile_id, artifact_ids, custom_paths, remote_paths


def _build_collection_plan_for_selection(
    system: System,
    provider_id: str,
    *,
    profile_id: str | None = None,
    artifact_ids: list | None = None,
    custom_paths: list | None = None,
    remote_paths: list | None = None,
    reject_all_unsupported: bool = False,
):
    from .collection_selection import (
        CollectionSelectionError,
        all_steps_unsupported_error,
        resolve_collection_selection,
        resolve_sentinelone_tier,
    )
    from .edr_collection.planner import plan as build_collection_plan

    try:
        resolved = resolve_collection_selection(
            system,
            profile_id=profile_id,
            artifact_ids=artifact_ids,
            custom_paths=custom_paths,
            remote_paths=remote_paths,
        )
    except CollectionSelectionError as exc:
        return None, None, str(exc.detail)

    s1_tier = None
    if provider_id == AcquisitionJob.PROVIDER_SENTINELONE:
        s1_tier = resolve_sentinelone_tier(system.organization)
    built_plan = build_collection_plan(
        resolved.profile,
        system,
        provider_id,
        sentinelone_tier=s1_tier,
    )
    if reject_all_unsupported:
        unsupported_error = all_steps_unsupported_error(built_plan)
        if unsupported_error:
            return None, None, unsupported_error
    return resolved, built_plan, None


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def system_collection_plan_preview(request, system_id):
    """Preview collection plan steps for a profile or ad-hoc selection."""
    if not is_staff_user(request.user) and not user_can_access_system(request.user, int(system_id)):
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        source = dict(request.query_params)
    else:
        source = request.data if isinstance(request.data, dict) else {}

    provider_id = (source.get("provider") or "").strip().lower()
    if not provider_id:
        return Response(
            {"error": "provider is required."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    profile_id, artifact_ids, custom_paths, remote_paths = _collection_selection_from_mapping(
        source,
        from_query=request.method == "GET",
    )
    if not profile_id and artifact_ids is None and remote_paths is None and custom_paths is None:
        return Response(
            {
                "error": (
                    "Provide profile_id (GET), or profile_id / artifact_ids / "
                    "remote_paths in the body (POST)."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    resolved, built_plan, error = _build_collection_plan_for_selection(
        system,
        provider_id,
        profile_id=profile_id,
        artifact_ids=artifact_ids
        if artifact_ids is not None
        else ([] if custom_paths is not None else None),
        custom_paths=custom_paths,
        remote_paths=remote_paths,
    )
    if error:
        return Response({"error": error}, status=status.HTTP_400_BAD_REQUEST)
    assert resolved is not None and built_plan is not None

    payload = {
        "system_id": system.id,
        "provider": provider_id,
        "profile_id": resolved.storage_profile_id or None,
        "profile_name": resolved.profile_name,
        "selection_type": resolved.selection_type,
        **built_plan.to_dict(),
    }
    return Response(payload)


@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def system_acquisition_jobs(request, system_id):
    """GET/POST /api/systems/{id}/acquisition-jobs/"""
    if denied := check_system_access(request, system_id, "system_acquisition_jobs"):
        return denied
    try:
        system = System.objects.select_related("organization").get(id=system_id)
    except System.DoesNotExist:
        return Response({"error": "System not found"}, status=status.HTTP_404_NOT_FOUND)

    if request.method == "GET":
        jobs = _filter_acquisition_jobs_for_user(
            AcquisitionJob.objects.filter(system=system)
            .select_related("initiated_by", "system", "organization")
            .prefetch_related("artifacts__system_acquisition")
            .order_by("-created_at"),
            request.user,
        )[:50]
        job_list = list(jobs)
        return Response({"jobs": _serialize_jobs_for_system(job_list, include_artifacts=False)})

    profile_id = (request.data.get("profile_id") or "").strip() or None
    remote_paths = request.data.get("remote_paths")
    artifact_ids = request.data.get("artifact_ids")
    custom_paths = request.data.get("custom_paths")
    source = (request.data.get("source") or AcquisitionJob.SOURCE_EDR).strip()

    if source == AcquisitionJob.SOURCE_OFFLINE:
        from .acquisition_job_service import (
            attach_offline_collection_cloud_upload,
            create_offline_acquisition_job,
        )
        from .scanner_discovery import discover_scannable_artifacts
        from .tasks import _get_system_raw_folder

        upload_filename = (request.data.get("upload_filename") or "").strip()
        raw_folder = _get_system_raw_folder(system)
        discovered = discover_scannable_artifacts(raw_folder) if os.path.isdir(raw_folder) else []
        job = create_offline_acquisition_job(
            system,
            initiated_by=request.user,
            upload_filename=upload_filename,
            discovered_artifacts=discovered,
        )
        latest_compressed = (
            CompressedFile.objects.filter(system=system).order_by("-uploaded_at").first()
        )
        if (
            latest_compressed
            and latest_compressed.file
            and os.path.isfile(latest_compressed.file.path)
        ):
            attach_offline_collection_cloud_upload(
                job,
                system,
                local_path=latest_compressed.file.path,
                filename=os.path.basename(latest_compressed.file.name),
                initiated_by=request.user,
            )
        return Response(_serialize_job(job, include_artifacts=True), status=status.HTTP_201_CREATED)

    from .acquisition_job_service import create_edr_acquisition_job
    from .edr_collection.dispatch import resolve_manual_provider
    from .edr_collection.registry import get_collection_backend
    from .edr_collection.types import COLLECTION_STARTABLE_STATES

    provider_raw = (request.data.get("provider") or "").strip() or None
    provider_id, resolve_error = resolve_manual_provider(system, provider_raw)
    if resolve_error or not provider_id:
        return Response(
            {"error": resolve_error or "Collection is not supported on this host."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    backend = get_collection_backend(provider_id)
    if backend is None:
        return Response(
            {"error": f"Unknown collection provider: {provider_id}"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    capability = backend.capability(system)
    if capability.state not in COLLECTION_STARTABLE_STATES:
        return Response(
            {"error": capability.reason or "Collection is not supported on this EDR."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if provider_id == AcquisitionJob.PROVIDER_FALCON:
        validation_error = _validate_edr_job_system(system)
        if validation_error:
            return validation_error

    resolved, built_plan, selection_error = _build_collection_plan_for_selection(
        system,
        provider_id,
        profile_id=profile_id,
        artifact_ids=artifact_ids
        if artifact_ids is not None
        else ([] if custom_paths is not None else None),
        custom_paths=custom_paths if custom_paths is not None else None,
        remote_paths=remote_paths if isinstance(remote_paths, list) else None,
        reject_all_unsupported=True,
    )
    if selection_error:
        return Response({"error": selection_error}, status=status.HTTP_400_BAD_REQUEST)
    assert resolved is not None and built_plan is not None

    plan_payload = built_plan.to_dict()
    plan_payload["profile_name"] = resolved.profile_name
    plan_payload["selection_type"] = resolved.selection_type
    plan_steps = list(built_plan.steps)
    storage_profile_id = resolved.storage_profile_id or None

    try:
        job = create_edr_acquisition_job(
            system,
            profile_id=storage_profile_id,
            remote_paths=remote_paths if isinstance(remote_paths, list) else None,
            initiated_by=request.user,
            provider=provider_id,
            trigger=AcquisitionJob.TRIGGER_MANUAL,
            plan=plan_payload,
            plan_steps=plan_steps,
            profile_name=resolved.profile_name,
            selection_type=resolved.selection_type,
        )
    except ValueError as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)

    ensure_acquisitions_dir(system)

    try:
        task_id = _queue_acquisition_job(job.id)
    except Exception as exc:
        logger.exception("Failed to start acquisition job for system %s", system_id)
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = str(exc)
        job.save(update_fields=["status", "error"])
        return Response(
            {"error": f"Could not start acquisition job: {exc}"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    job.celery_task_id = task_id
    job.save(update_fields=["celery_task_id"])

    job = _get_job_or_404(job_id=job.id, system_id=system.id)
    payload = _serialize_single_job(job, include_artifacts=True)
    payload["task_id"] = task_id
    payload["message"] = "Acquisition job queued. Track progress on the Systems tab."
    return Response(payload, status=status.HTTP_202_ACCEPTED)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_acquisition_job_detail(request, system_id, job_id):
    """GET /api/systems/{id}/acquisition-jobs/{job_id}/"""
    if denied := check_system_access(request, system_id, "system_acquisition_job_detail"):
        return denied
    job = _get_job_or_404(job_id=job_id, system_id=system_id)
    if not job:
        return _acquisition_job_access_denied_response()
    if not _user_can_view_acquisition_job(request.user, job):
        return _acquisition_job_access_denied_response()

    return Response(_serialize_single_job(job, include_artifacts=True))


def _status_payload_for_job(job: AcquisitionJob, result: AsyncResult) -> dict:
    """Merge live DB artifact state with Celery task metadata."""
    base = _serialize_single_job(job, include_artifacts=True)
    if result.state == "PENDING":
        return base | {"poll_status": "queued", "state": result.state, "message": "Queued"}
    if result.state == "PROGRESS":
        meta = result.info or {}
        return base | {
            "poll_status": meta.get("phase", "running"),
            "state": result.state,
            "message": meta.get("message", ""),
            "current": meta.get("current"),
            "total": meta.get("total"),
        }
    if result.state == "SUCCESS":
        payload = result.result or {}
        return base | {
            "poll_status": payload.get("status", job.status),
            "state": result.state,
            "summary": payload.get("summary", job.summary),
            "error": payload.get("error"),
        }
    if result.state == "FAILURE":
        err = _format_celery_failure(result.result)
        if isinstance(result.info, dict):
            err = result.info.get("error") or err
        return base | {"poll_status": "failed", "state": result.state, "error": err}
    return base | {
        "poll_status": result.state.lower(),
        "state": result.state,
        "message": "Working…",
    }


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def system_acquisition_job_cancel(request, system_id, job_id):
    """POST /api/systems/{id}/acquisition-jobs/{job_id}/cancel/ — Velociraptor collections (C2)."""
    if denied := check_system_access(request, system_id, "system_acquisition_job_cancel"):
        return denied
    job = _get_job_or_404(job_id=job_id, system_id=system_id)
    if not job:
        return _acquisition_job_access_denied_response()

    if job.provider != AcquisitionJob.PROVIDER_VELOCIRAPTOR:
        return Response(
            {
                "error": (
                    "Cancel is only supported for Velociraptor collections "
                    "started from Find Evil Core."
                )
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    from processor.models import OrganizationVelociraptorIntegration

    integration = OrganizationVelociraptorIntegration.objects.filter(
        organization=job.organization
    ).first()
    if not integration:
        return Response(
            {"error": "Velociraptor is not configured for this organization."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    from processor.edr_connectors.velociraptor.collection_poll import cancel_velociraptor_job

    if job.status == AcquisitionJob.STATUS_CANCELLED:
        return Response(_serialize_single_job(job, include_artifacts=False))

    if job.status not in (
        AcquisitionJob.STATUS_QUEUED,
        AcquisitionJob.STATUS_RUNNING,
    ):
        return Response(
            {"error": f"Cannot cancel a collection in status={job.status}."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    if not (job.provenance_flow_id or "").strip() or not (job.provenance_client_id or "").strip():
        return Response(
            {"error": "This collection has no Velociraptor flow id."},
            status=status.HTTP_400_BAD_REQUEST,
        )

    result = cancel_velociraptor_job(job, integration, actor_user=request.user)
    if not result.get("success"):
        err = result.get("error") or "Could not cancel the collection."
        code = (
            status.HTTP_403_FORBIDDEN
            if result.get("error_kind") == "permission_denied"
            else (status.HTTP_400_BAD_REQUEST)
        )
        payload = {"error": err}
        if result.get("error_kind"):
            payload["error_kind"] = result["error_kind"]
        return Response(payload, status=code)

    job = _get_job_or_404(job_id=job_id, system_id=system_id)
    return Response(_serialize_single_job(job, include_artifacts=False))


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def system_acquisition_job_status(request, system_id, job_id):
    """GET /api/systems/{id}/acquisition-jobs/{job_id}/status/ — poll Celery progress."""
    if denied := check_system_access(request, system_id, "system_acquisition_job_status"):
        return denied
    job = _get_job_or_404(job_id=job_id, system_id=system_id)
    if not job:
        return _acquisition_job_access_denied_response()
    if not _user_can_view_acquisition_job(request.user, job):
        return _acquisition_job_access_denied_response()

    from .acquisition_job_service import reconcile_stale_acquisition_job
    from .acquisition_parse_summary import reconcile_parsing_state_for_read

    reconcile_stale_acquisition_job(job)
    reconcile_parsing_state_for_read(system_id)
    job = _get_job_or_404(job_id=job_id, system_id=system_id)

    if not job.celery_task_id:
        return Response(
            _serialize_single_job(job, include_artifacts=True) | {"poll_status": job.status}
        )

    result = AsyncResult(job.celery_task_id)
    # Re-fetch so artifact rows reflect in-progress/completed pulls.
    job = _get_job_or_404(job_id=job_id, system_id=system_id)
    return Response(_status_payload_for_job(job, result))
