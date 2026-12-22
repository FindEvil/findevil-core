"""
Execute SentinelOne endpoint File Fetch acquisition jobs (Control tier).

Submits fetch-files commands, polls activities, downloads same-origin zips,
extracts members, and stages under the acquisition raw folder before Parse.
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
import time
import zipfile
from typing import Optional

from django.utils import timezone

from .acquisition_job_service import ProgressCallback, ensure_acquisitions_dir
from .edr_collection.sentinelone_planner import (
    FILE_FETCH_MAX_DOWNLOAD_BYTES,
    batch_fetch_paths,
)
from .edr_collection.types import CollectionPlan, PlanStep
from .integration_crypto import decrypt_secret, encrypt_secret
from .models import (
    AcquisitionArtifact,
    AcquisitionJob,
    OrganizationSentinelOneIntegration,
    SystemAcquisition,
)
from .sentinelone_capabilities import connector_for_integration
from .sentinelone_threat_file import generate_archive_password
from .utils import _resolved_member_path, _validate_zip_archive_members

logger = logging.getLogger(__name__)

_POLL_INTERVAL_SEC = 3.0
_MAX_POLL_SEC = 300.0

_SIZE_ERROR_MESSAGE = (
    "SentinelOne rejected this File Fetch command because the combined archive "
    "would exceed the Control-tier size limit."
)


def _normalize_host_path(path: str) -> str:
    text = (path or "").strip().replace("/", "\\")
    return text.lower()


def _match_member_to_path(member_name: str, remote_path: str) -> bool:
    member = _normalize_host_path(member_name)
    remote = _normalize_host_path(remote_path)
    if member == remote:
        return True
    return member.endswith(remote) or remote.endswith(member)


def extract_fetch_members(
    archive_path: str,
    password: str,
    expected_paths: list[str],
) -> dict[str, bytes]:
    """
    Extract zip members that correspond to requested remote paths.

    Returns mapping remote_path -> bytes. Does not log ``password``.
    """
    outcomes: dict[str, bytes] = {}
    with zipfile.ZipFile(archive_path) as zf:
        _validate_zip_archive_members(zf)
        if password:
            zf.setpassword(password.encode("utf-8"))
        for remote_path in expected_paths:
            matched_name: Optional[str] = None
            for info in zf.infolist():
                if info.is_dir():
                    continue
                if _match_member_to_path(info.filename, remote_path):
                    matched_name = info.filename
                    break
            if not matched_name:
                continue
            with tempfile.TemporaryDirectory(prefix="s1-fetch-") as tmp:
                _resolved_member_path(tmp, matched_name)
            try:
                data = zf.read(matched_name)
            except RuntimeError as exc:
                raise ValueError("Could not decrypt the SentinelOne fetch archive.") from exc
            if data:
                outcomes[remote_path] = data
    return outcomes


def _store_encrypted_password(job: AcquisitionJob, batch_index: int, password: str) -> None:
    summary = dict(job.summary or {})
    secrets = dict(summary.get("s1_fetch_secrets") or {})
    secrets[str(batch_index)] = encrypt_secret(password)
    summary["s1_fetch_secrets"] = secrets
    job.summary = summary
    job.save(update_fields=["summary"])


def _public_summary(summary: dict | None) -> dict:
    """Drop internal encrypted secrets before API responses."""
    if not isinstance(summary, dict):
        return {}
    out = dict(summary)
    out.pop("s1_fetch_secrets", None)
    return out


def execute_sentinelone_acquisition_job(
    job_id: int,
    *,
    on_progress: ProgressCallback | None = None,
    sleep_fn=time.sleep,
) -> dict:
    job = (
        AcquisitionJob.objects.select_related("system", "organization", "initiated_by")
        .prefetch_related("artifacts")
        .filter(id=job_id)
        .first()
    )
    if not job:
        return {"success": False, "error": "Acquisition job not found."}

    system = job.system
    meta = system.system_metadata or {}
    agent_id = str(meta.get("edr_system_id") or "").strip()
    if not agent_id:
        return _fail_job(job, "This host has no SentinelOne agent ID. Sync hosts first.")

    integration = OrganizationSentinelOneIntegration.objects.filter(
        organization=system.organization
    ).first()
    if not integration:
        return _fail_job(job, "SentinelOne is not configured for this organization.")

    try:
        connector = connector_for_integration(integration)
    except ValueError as exc:
        return _fail_job(job, str(exc))

    plan_dict = job.plan if isinstance(job.plan, dict) else {}
    steps = _plan_steps_from_dict(plan_dict)
    plan = CollectionPlan(
        steps=steps,
        notice=str(plan_dict.get("notice") or ""),
    )
    pending_paths = [step.remote_path for step in steps if step.status == "ok"]
    batches = batch_fetch_paths(pending_paths)

    artifacts = list(job.artifacts.order_by("id"))
    artifact_by_path = {_normalize_host_path(a.remote_path): a for a in artifacts}

    skipped = sum(1 for a in artifacts if a.status == AcquisitionArtifact.STATUS_SKIPPED)
    succeeded = 0
    failed = 0

    def progress(phase: str, message: str, current: int | None = None, count: int | None = None):
        if on_progress:
            on_progress(phase, message, current, count)

    job.status = AcquisitionJob.STATUS_RUNNING
    job.started_at = timezone.now()
    summary = dict(job.summary or {})
    summary["collection_notice"] = plan.notice or summary.get("collection_notice") or ""
    job.summary = summary
    job.save(update_fields=["status", "started_at", "summary"])

    save_dir = ensure_acquisitions_dir(system)
    submit_started = timezone.now()

    try:
        for batch_index, batch_paths in enumerate(batches, start=1):
            password = generate_archive_password()
            _store_encrypted_password(job, batch_index, password)

            progress(
                "batch",
                f"Requesting File Fetch batch {batch_index}/{len(batches)}",
                batch_index,
                len(batches),
            )
            submit = connector.submit_agent_fetch_files(agent_id, batch_paths, password=password)
            if not submit.get("ok"):
                reason = str(submit.get("error") or "File Fetch submit failed.")
                is_size = submit.get("error_code") == "size" or "size" in reason.lower()
                for remote_path in batch_paths:
                    artifact = artifact_by_path.get(_normalize_host_path(remote_path))
                    if not artifact:
                        continue
                    artifact.status = AcquisitionArtifact.STATUS_FAILED
                    artifact.error = _SIZE_ERROR_MESSAGE if is_size else reason
                    artifact.completed_at = timezone.now()
                    artifact.save(update_fields=["status", "error", "completed_at"])
                    failed += 1
                continue

            batch_uuid = submit.get("command_batch_uuid")
            download_url: Optional[str] = None
            deadline = time.monotonic() + _MAX_POLL_SEC
            while time.monotonic() < deadline:
                polled = connector.poll_fetch_file_download_url(
                    agent_id=agent_id,
                    command_batch_uuid=batch_uuid,
                    created_at_gte=submit_started,
                )
                if polled.get("ok"):
                    download_url = polled.get("download_url")
                    break
                sleep_fn(_POLL_INTERVAL_SEC)

            if not download_url:
                reason = "Timed out waiting for SentinelOne File Fetch download."
                for remote_path in batch_paths:
                    artifact = artifact_by_path.get(_normalize_host_path(remote_path))
                    if not artifact:
                        continue
                    artifact.status = AcquisitionArtifact.STATUS_FAILED
                    artifact.error = reason
                    artifact.completed_at = timezone.now()
                    artifact.save(update_fields=["status", "error", "completed_at"])
                    failed += 1
                continue

            with tempfile.TemporaryDirectory(prefix="s1-endpoint-fetch-") as scratch:
                archive_path = os.path.join(scratch, f"fetch-batch-{batch_index}.zip")
                dl = connector.download_endpoint_fetch_archive(
                    download_url,
                    dest_path=archive_path,
                    max_bytes=FILE_FETCH_MAX_DOWNLOAD_BYTES,
                )
                if not dl.get("ok"):
                    reason = str(dl.get("error") or "Download failed.")
                    if dl.get("error_code") == "download_too_large":
                        reason = _SIZE_ERROR_MESSAGE
                    for remote_path in batch_paths:
                        artifact = artifact_by_path.get(_normalize_host_path(remote_path))
                        if not artifact:
                            continue
                        artifact.status = AcquisitionArtifact.STATUS_FAILED
                        artifact.error = reason
                        artifact.completed_at = timezone.now()
                        artifact.save(update_fields=["status", "error", "completed_at"])
                        failed += 1
                    continue

                try:
                    extracted = extract_fetch_members(archive_path, password, batch_paths)
                except ValueError as exc:
                    reason = str(exc)
                    for remote_path in batch_paths:
                        artifact = artifact_by_path.get(_normalize_host_path(remote_path))
                        if not artifact:
                            continue
                        artifact.status = AcquisitionArtifact.STATUS_FAILED
                        artifact.error = reason
                        artifact.completed_at = timezone.now()
                        artifact.save(update_fields=["status", "error", "completed_at"])
                        failed += 1
                    continue

                for remote_path in batch_paths:
                    artifact = artifact_by_path.get(_normalize_host_path(remote_path))
                    if not artifact:
                        continue
                    artifact.started_at = artifact.started_at or timezone.now()
                    file_bytes = extracted.get(remote_path)
                    if not file_bytes:
                        artifact.status = AcquisitionArtifact.STATUS_FAILED
                        artifact.error = "File was not present in the SentinelOne archive."
                        artifact.completed_at = timezone.now()
                        artifact.save(
                            update_fields=["status", "error", "completed_at", "started_at"]
                        )
                        failed += 1
                        continue

                    local_name = os.path.basename(remote_path.replace("\\", "/")) or "fetched.bin"
                    saved_path = os.path.join(save_dir, local_name)
                    with open(saved_path, "wb") as handle:
                        handle.write(file_bytes)
                    digest = hashlib.sha256(file_bytes).hexdigest()

                    from .storage_backends.upload import persist_and_upload_acquisition

                    cloud_fields = persist_and_upload_acquisition(
                        system,
                        remote_path=remote_path,
                        saved_path=saved_path,
                        saved_filename=local_name,
                        sha256=digest,
                        size_bytes=len(file_bytes),
                        edr_provider="sentinelone",
                        on_progress=lambda phase, message: progress(
                            phase, message, batch_index, len(batches)
                        ),
                        job=job,
                        initiated_by=job.initiated_by,
                        status=SystemAcquisition.STATUS_SUCCESS,
                    )
                    acquisition = SystemAcquisition.objects.get(id=cloud_fields["acquisition_id"])
                    artifact.system_acquisition = acquisition
                    artifact.status = AcquisitionArtifact.STATUS_SUCCESS
                    artifact.completed_at = timezone.now()
                    artifact.save(
                        update_fields=["status", "completed_at", "system_acquisition", "started_at"]
                    )
                    succeeded += 1
    except Exception:
        logger.exception("SentinelOne File Fetch job failed for job_id=%s", job_id)
        return _fail_job(job, "SentinelOne File Fetch acquisition failed.")

    total = len(artifacts)
    summary = _public_summary(dict(job.summary or {}))
    summary.update(
        {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "skipped": skipped,
            "collection_notice": plan.notice or summary.get("collection_notice") or "",
        }
    )
    job.summary = {**dict(job.summary or {}), **summary}
    job.completed_at = timezone.now()

    if failed == 0 and succeeded > 0:
        job.status = AcquisitionJob.STATUS_COMPLETE
    elif succeeded == 0 and failed > 0:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "All collectible artifacts failed on SentinelOne File Fetch."
    elif succeeded == 0 and failed == 0 and skipped == total:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "No artifacts were collectible on SentinelOne File Fetch for this profile."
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
        "summary": _public_summary(job.summary),
        "error": job.error or None,
        "parse_task_id": parse_task_id,
    }


def _plan_steps_from_dict(plan_dict: dict) -> list[PlanStep]:
    steps: list[PlanStep] = []
    for entry in plan_dict.get("steps") or []:
        if not isinstance(entry, dict):
            continue
        steps.append(
            PlanStep(
                label=str(entry.get("label") or ""),
                remote_path=str(entry.get("remote_path") or ""),
                native=str(entry.get("native") or entry.get("remote_path") or ""),
                status=entry.get("status") or "ok",
                reason=str(entry.get("reason") or ""),
            )
        )
    return steps


def _fail_job(job: AcquisitionJob, message: str) -> dict:
    job.status = AcquisitionJob.STATUS_FAILED
    job.error = message
    job.completed_at = timezone.now()
    job.save(update_fields=["status", "error", "completed_at"])
    return {"success": False, "error": message}


def load_batch_password(job: AcquisitionJob, batch_index: int) -> Optional[str]:
    """Decrypt a stored batch password for retries (never log the return value)."""
    summary = job.summary or {}
    secrets = summary.get("s1_fetch_secrets") or {}
    enc = secrets.get(str(batch_index))
    if not enc:
        return None
    return decrypt_secret(enc)
