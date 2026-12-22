"""Import finished Velociraptor collection flows on the same AcquisitionJob row (Spec v3 C3)."""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from django.conf import settings
from django.utils import timezone

from processor.edr_connectors.velociraptor.client import VelociraptorClient
from processor.edr_connectors.velociraptor.collections import (
    COLLECTION_CAP_MESSAGE,
    UPLOADS_QUERY,
    _artifacts_from_flow,
    _upload_size,
    assert_listed_collection_within_cap,
    parse_flow_collected_at,
)
from processor.edr_connectors.velociraptor.import_job import client_for_integration
from processor.edr_connectors.velociraptor.import_storage import resolve_import_destination
from processor.edr_connectors.velociraptor.limits import LimitValidationError
from processor.models import AcquisitionJob, OrganizationVelociraptorIntegration

logger = logging.getLogger(__name__)

COLLECTION_PARTIAL_MAX_BYTES_NOTICE = (
    "The Velociraptor collection stopped at the organization's size limit. "
    "Imported files are kept; some profile paths may not have been collected."
)

_SUMMARY_IMPORT_QUEUED = "vr_import_queued"


def listed_bytes_for_flow(
    flow_row: dict[str, Any],
    *,
    client: VelociraptorClient,
    client_id: str,
    flow_id: str,
) -> int:
    """Total uploaded bytes for a flow (listing hint, capped before import)."""
    listed = int(flow_row.get("total_uploaded_bytes") or flow_row.get("TotalUploadedBytes") or 0)
    if listed > 0:
        return listed
    total = 0
    for row in client.run_query(UPLOADS_QUERY, {"ClientId": client_id, "FlowId": flow_id}):
        if isinstance(row, dict):
            total += _upload_size(row)
    return total


def _job_collection_max_bytes(
    job: AcquisitionJob, integration: OrganizationVelociraptorIntegration
) -> int:
    plan = job.plan if isinstance(job.plan, dict) else {}
    limits = plan.get("limits") if isinstance(plan.get("limits"), dict) else {}
    raw = limits.get("max_bytes")
    if raw is not None:
        try:
            return int(raw)
        except (TypeError, ValueError):
            pass
    return int(integration.max_collection_bytes)


def flow_stopped_at_max_bytes(
    flow_row: dict[str, Any],
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
    *,
    listed_bytes: int,
) -> bool:
    """True when the server stopped the flow because of max_bytes (partial collection)."""
    for key in ("status", "Status", "status_message", "StatusMessage", "message", "Message"):
        text = str(flow_row.get(key) or "").lower()
        if "max_bytes" in text:
            return True
        if "size" in text and "limit" in text:
            return True
    if bool(flow_row.get("stopped_at_max_bytes") or flow_row.get("StoppedAtMaxBytes")):
        return True
    cap = _job_collection_max_bytes(job, integration)
    if cap > 0 and listed_bytes >= cap:
        return True
    return False


def queue_velociraptor_collection_import(job_id: int) -> bool:
    """Queue collection import. Celery args are ids only — never YAML."""
    try:
        from processor.tasks import import_velociraptor_collection_job

        import_velociraptor_collection_job.delay(job_id)
        logger.info("Queued Velociraptor collection import job %s", job_id)
        return True
    except Exception as exc:
        logger.warning("Could not queue Velociraptor collection import job %s: %s", job_id, exc)
        if not settings.DEBUG:
            return False
        try:
            from processor.tasks import import_velociraptor_collection_job

            import_velociraptor_collection_job(job_id)
            return True
        except Exception:
            logger.exception("Inline Velociraptor collection import failed for job_id=%s", job_id)
            return False


def prepare_started_job_for_import(
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
    flow_row: dict[str, Any],
    *,
    client: VelociraptorClient,
    listed_bytes: int,
    stopped_at_max_bytes: bool,
) -> None:
    """Fill provenance and storage fields on an existing collection job before #424 import."""
    client_id = (job.provenance_client_id or "").strip()
    flow_id = (job.provenance_flow_id or "").strip()
    case = job.organization
    dest = resolve_import_destination(case)
    artifacts = _artifacts_from_flow(flow_row)
    collected_at = parse_flow_collected_at(flow_row)

    summary = dict(job.summary) if isinstance(job.summary, dict) else {}
    summary.update(
        {
            "flow_state": "finished",
            "listed_bytes": listed_bytes,
            "storage_kind": dest.kind,
            "storage_notice": dest.notice,
            "storage_provider": dest.storage_provider,
            "storage_bucket": dest.bucket,
            "phase": "importing",
        }
    )
    if stopped_at_max_bytes:
        summary["stopped_at_max_bytes"] = True
        summary["collection_notice"] = COLLECTION_PARTIAL_MAX_BYTES_NOTICE

    if not job.provenance_server:
        job.provenance_server = f"{integration.server_address}:{integration.api_port}"
    if artifacts and not job.provenance_artifacts:
        job.provenance_artifacts = artifacts
    if collected_at and not job.provenance_collected_at:
        job.provenance_collected_at = collected_at
    if not job.storage_folder:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        job.storage_folder = f"job_vr_{flow_id}_{stamp}"

    job.summary = summary
    job.status = AcquisitionJob.STATUS_RUNNING
    job.error = ""
    job.save(
        update_fields=[
            "provenance_server",
            "provenance_artifacts",
            "provenance_collected_at",
            "storage_folder",
            "summary",
            "status",
            "error",
        ]
    )


def apply_finished_flow_to_job(
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
    flow_row: dict[str, Any],
    *,
    client: VelociraptorClient | None = None,
) -> dict[str, Any]:
    """On FINISHED: enforce caps, prepare the row, queue import once (idempotent)."""
    dial = client or client_for_integration(integration)
    client_id = (job.provenance_client_id or "").strip()
    flow_id = (job.provenance_flow_id or "").strip()
    if not client_id or not flow_id:
        return {"job_id": job.id, "updated": False, "reason": "missing_provenance"}

    listed_bytes = listed_bytes_for_flow(
        flow_row, client=dial, client_id=client_id, flow_id=flow_id
    )
    try:
        assert_listed_collection_within_cap(listed_bytes, integration.max_collection_bytes)
    except LimitValidationError:
        now = timezone.now()
        summary = dict(job.summary) if isinstance(job.summary, dict) else {}
        summary["flow_state"] = "finished"
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = COLLECTION_CAP_MESSAGE
        job.completed_at = now
        job.summary = summary
        job.save(update_fields=["status", "error", "completed_at", "summary"])
        return {
            "job_id": job.id,
            "updated": True,
            "flow_state": "finished",
            "refused": "over_cap",
        }

    summary = dict(job.summary) if isinstance(job.summary, dict) else {}
    if summary.get(_SUMMARY_IMPORT_QUEUED):
        if summary.get("flow_state") != "finished":
            summary["flow_state"] = "finished"
            job.summary = summary
            job.save(update_fields=["summary"])
        return {
            "job_id": job.id,
            "updated": False,
            "flow_state": "finished",
            "import": "already_queued",
        }

    stopped = flow_stopped_at_max_bytes(flow_row, job, integration, listed_bytes=listed_bytes)
    prepare_started_job_for_import(
        job,
        integration,
        flow_row,
        client=dial,
        listed_bytes=listed_bytes,
        stopped_at_max_bytes=stopped,
    )
    queued = queue_velociraptor_collection_import(job.id)
    job.refresh_from_db()
    summary = dict(job.summary) if isinstance(job.summary, dict) else {}
    if queued:
        summary[_SUMMARY_IMPORT_QUEUED] = True
        job.summary = summary
        job.save(update_fields=["summary"])
    return {
        "job_id": job.id,
        "updated": True,
        "flow_state": "finished",
        "import_queued": queued,
        "stopped_at_max_bytes": stopped,
    }
