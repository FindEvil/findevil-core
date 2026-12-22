"""Poll Velociraptor collection flows, expire stale queues, and cancel (Spec v3 C2)."""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import timedelta
from typing import Any, Literal

from django.db import transaction
from django.utils import timezone

from processor.edr_collection.audit import record_collection_audit_event
from processor.edr_connectors.velociraptor.client import VelociraptorClient
from processor.edr_connectors.velociraptor.collections import FLOWS_QUERY, _first_str
from processor.edr_connectors.velociraptor.errors import VelociraptorError
from processor.edr_connectors.velociraptor.import_job import client_for_integration
from processor.edr_connectors.velociraptor.write_gate import require_start_collections
from processor.models import AcquisitionJob, OrganizationVelociraptorIntegration

logger = logging.getLogger(__name__)

FlowPollState = Literal["queued", "running", "finished", "failed", "cancelled", "unknown"]

QUEUED_FLOW_STATES = frozenset({"QUEUED", "PENDING", "WAITING", "UNRESPONSIVE"})
RUNNING_FLOW_STATES = frozenset({"RUNNING", "EXECUTING", "IN_PROGRESS", "STARTED"})
FINISHED_FLOW_STATES = frozenset({"FINISHED", "COMPLETE", "COMPLETED", "SUCCESS"})
FAILED_FLOW_STATES = frozenset({"ERROR", "FAILED", "CRASHED"})
CANCELLED_FLOW_STATES = frozenset({"CANCELLED", "CANCELED", "STOPPED"})

OPEN_JOB_STATUSES = (
    AcquisitionJob.STATUS_QUEUED,
    AcquisitionJob.STATUS_RUNNING,
)

COLLECTION_QUEUE_MAX_AGE = timedelta(days=7)

EVENT_COLLECTION_CANCEL = "collection_cancel"
EVENT_COLLECTION_EXPIRED = "collection_expired"


def map_flow_state(raw: str) -> FlowPollState:
    """Map a Velociraptor flow state string to a normalized poll state."""
    token = (raw or "").strip().upper()
    if not token:
        return "unknown"
    if token in QUEUED_FLOW_STATES:
        return "queued"
    if token in RUNNING_FLOW_STATES:
        return "running"
    if token in FINISHED_FLOW_STATES:
        return "finished"
    if token in FAILED_FLOW_STATES:
        return "failed"
    if token in CANCELLED_FLOW_STATES:
        return "cancelled"
    return "unknown"


def _flow_id_from_row(row: dict[str, Any]) -> str:
    return _first_str(row, "session_id", "SessionId", "flow_id", "FlowId")


def find_flow_row(rows: list[dict[str, Any]], flow_id: str) -> dict[str, Any] | None:
    target = (flow_id or "").strip()
    if not target:
        return None
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        if _flow_id_from_row(row) == target:
            return row
    return None


def job_status_for_flow_state(state: FlowPollState) -> str | None:
    """AcquisitionJob.status for a normalized flow state (None = leave unchanged)."""
    if state == "queued":
        return AcquisitionJob.STATUS_QUEUED
    if state == "running":
        return AcquisitionJob.STATUS_RUNNING
    if state == "finished":
        # Import on FINISHED is ticket C3; keep the row active until then.
        return AcquisitionJob.STATUS_RUNNING
    if state == "failed":
        return AcquisitionJob.STATUS_FAILED
    if state == "cancelled":
        return AcquisitionJob.STATUS_CANCELLED
    return None


def _queued_longer_than_limit(job: AcquisitionJob, *, now=None) -> bool:
    now = now or timezone.now()
    anchor = job.started_at or job.created_at
    if anchor is None:
        return False
    return (now - anchor) >= COLLECTION_QUEUE_MAX_AGE


def _last_known_flow_state(job: AcquisitionJob) -> FlowPollState | None:
    summary = job.summary if isinstance(job.summary, dict) else {}
    raw = str(summary.get("flow_state") or "").strip().lower()
    if raw in ("queued", "running", "finished", "failed", "cancelled", "unknown"):
        return raw  # type: ignore[return-value]
    return None


def is_eligible_for_queue_expiry(job: AcquisitionJob, *, now=None) -> bool:
    """True when a 7-day-old job is still queued on the server (never running/finished)."""
    if not _queued_longer_than_limit(job, now=now):
        return False
    last = _last_known_flow_state(job)
    if last in ("running", "finished", "failed", "cancelled"):
        return False
    if last == "queued":
        return True
    # No poll snapshot yet: only jobs still queued locally (never started on server).
    return job.status == AcquisitionJob.STATUS_QUEUED


def _invoke_cancel_flow(
    integration: OrganizationVelociraptorIntegration,
    *,
    client_id: str,
    flow_id: str,
) -> None:
    grant = require_start_collections(integration)
    client = client_for_integration(integration)
    client.run_write(
        "cancel_flow",
        {"ClientId": client_id, "FlowId": flow_id},
        grant,
    )


def cancel_velociraptor_job(
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
    *,
    cancel_reason: str | None = None,
    actor_user=None,
    actor_label: str = "",
    audit_event: str = EVENT_COLLECTION_CANCEL,
    call_server: bool = True,
) -> dict[str, Any]:
    """Cancel a Velociraptor collection job (idempotent when already cancelled)."""
    if job.provider != AcquisitionJob.PROVIDER_VELOCIRAPTOR:
        return {
            "success": False,
            "error": "Cancel is only supported for Velociraptor collections started from Find Evil Core.",
        }
    client_id = (job.provenance_client_id or "").strip()
    flow_id = (job.provenance_flow_id or "").strip()
    if not client_id or not flow_id:
        return {
            "success": False,
            "error": "This collection has no Velociraptor flow id.",
        }

    if job.status == AcquisitionJob.STATUS_CANCELLED:
        return {"success": True, "status": job.status, "idempotent": True}

    if job.status not in OPEN_JOB_STATUSES:
        return {
            "success": False,
            "error": f"Cannot cancel a collection in status={job.status}.",
        }

    if call_server:
        try:
            _invoke_cancel_flow(integration, client_id=client_id, flow_id=flow_id)
        except VelociraptorError as exc:
            return {"success": False, "error": exc.plain_message, "error_kind": exc.kind.value}
        except Exception:
            logger.exception("Velociraptor cancel_flow failed for job %s", job.id)
            return {"success": False, "error": "Could not cancel the Velociraptor collection."}

    now = timezone.now()
    summary = dict(job.summary) if isinstance(job.summary, dict) else {}
    if cancel_reason:
        summary["cancel_reason"] = cancel_reason
    job.status = AcquisitionJob.STATUS_CANCELLED
    job.summary = summary
    job.completed_at = now
    job.error = ""
    job.save(update_fields=["status", "summary", "completed_at", "error"])

    record_collection_audit_event(
        organization=job.organization,
        system=job.system,
        job=job,
        event_type=audit_event,
        provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
        actor_user=actor_user,
        actor_label=actor_label or job.trigger or AcquisitionJob.TRIGGER_MANUAL,
        details={
            "profile_id": job.profile_id,
            "flow_id": flow_id,
            "client_id": client_id,
            "cancel_reason": cancel_reason or "",
        },
    )
    return {"success": True, "status": job.status}


def expire_queued_velociraptor_job(
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
) -> dict[str, Any]:
    """Cancel a flow that stayed queued past the 7-day limit."""
    return cancel_velociraptor_job(
        job,
        integration,
        cancel_reason="expired",
        actor_label="system",
        audit_event=EVENT_COLLECTION_EXPIRED,
        call_server=True,
    )


def _apply_flow_poll_to_job(
    job: AcquisitionJob,
    integration: OrganizationVelociraptorIntegration,
    flow_row: dict[str, Any] | None,
) -> dict[str, Any]:
    now = timezone.now()
    if flow_row is None:
        if is_eligible_for_queue_expiry(job, now=now):
            return expire_queued_velociraptor_job(job, integration)
        return {"job_id": job.id, "updated": False, "reason": "flow_not_found"}

    raw_state = _first_str(flow_row, "state", "State", "status", "Status")
    mapped = map_flow_state(raw_state)

    if mapped == "queued" and _queued_longer_than_limit(job, now=now):
        return expire_queued_velociraptor_job(job, integration)

    if mapped == "failed":
        message = "The Velociraptor collection failed on the server."
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = message
        job.completed_at = now
        summary = dict(job.summary) if isinstance(job.summary, dict) else {}
        summary["flow_state"] = mapped
        job.summary = summary
        job.save(update_fields=["status", "error", "completed_at", "summary"])
        return {"job_id": job.id, "updated": True, "flow_state": mapped}

    if mapped == "cancelled":
        summary = dict(job.summary) if isinstance(job.summary, dict) else {}
        job.status = AcquisitionJob.STATUS_CANCELLED
        job.completed_at = now
        job.error = ""
        summary["flow_state"] = mapped
        job.summary = summary
        job.save(update_fields=["status", "completed_at", "error", "summary"])
        return {"job_id": job.id, "updated": True, "flow_state": mapped}

    if mapped == "finished":
        from processor.edr_connectors.velociraptor.collection_finish import (
            apply_finished_flow_to_job,
        )

        return apply_finished_flow_to_job(job, integration, flow_row)

    new_status = job_status_for_flow_state(mapped)
    if new_status and new_status != job.status:
        job.status = new_status
        job.error = ""
        fields = ["status", "error"]
        summary = dict(job.summary) if isinstance(job.summary, dict) else {}
        if mapped in ("queued", "running", "finished"):
            summary["flow_state"] = mapped
            job.summary = summary
            fields.append("summary")
        job.save(update_fields=fields)
        return {"job_id": job.id, "updated": True, "flow_state": mapped}

    summary = dict(job.summary) if isinstance(job.summary, dict) else {}
    if mapped != "unknown" and summary.get("flow_state") != mapped:
        summary["flow_state"] = mapped
        job.summary = summary
        job.save(update_fields=["summary"])
        return {"job_id": job.id, "updated": True, "flow_state": mapped}

    return {"job_id": job.id, "updated": False, "flow_state": mapped}


def poll_open_velociraptor_jobs(
    integration: OrganizationVelociraptorIntegration,
    *,
    client: VelociraptorClient | None = None,
) -> dict[str, Any]:
    """One ``flows()`` call per client id with open Velociraptor jobs."""
    jobs = list(
        AcquisitionJob.objects.filter(
            organization_id=integration.organization_id,
            provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
            status__in=OPEN_JOB_STATUSES,
        )
        .exclude(provenance_client_id="")
        .exclude(provenance_flow_id="")
        .select_related("system", "organization")
        .order_by("id")
    )
    if not jobs:
        return {"jobs": 0, "clients": 0, "updated": 0, "expired": 0, "errors": []}

    by_client: dict[str, list[AcquisitionJob]] = defaultdict(list)
    for job in jobs:
        by_client[job.provenance_client_id.strip()].append(job)

    dial = client or client_for_integration(integration)
    stats = {"jobs": len(jobs), "clients": len(by_client), "updated": 0, "expired": 0, "errors": []}

    for client_id, client_jobs in by_client.items():
        try:
            flow_rows = dial.run_query(FLOWS_QUERY, {"ClientId": client_id})
        except VelociraptorError as exc:
            stats["errors"].append(
                {"client_id": client_id, "error": exc.plain_message, "kind": exc.kind.value}
            )
            integration.last_error = exc.plain_message[:8000]
            integration.save(update_fields=["last_error", "updated_at"])
            continue
        except Exception:
            logger.exception(
                "Velociraptor flows poll failed for org %s client %s",
                integration.organization_id,
                client_id,
            )
            stats["errors"].append(
                {
                    "client_id": client_id,
                    "error": "Could not read collection status from Velociraptor.",
                }
            )
            continue

        for job in client_jobs:
            flow_row = find_flow_row(flow_rows, job.provenance_flow_id)
            with transaction.atomic():
                job = AcquisitionJob.objects.select_for_update().get(pk=job.pk)
                if job.status not in OPEN_JOB_STATUSES:
                    continue
                result = _apply_flow_poll_to_job(job, integration, flow_row)
            job.refresh_from_db()
            if result.get("updated"):
                stats["updated"] += 1
            if (job.summary or {}).get("cancel_reason") == "expired":
                stats["expired"] += 1

    return stats


def poll_velociraptor_jobs_for_integration(
    integration: OrganizationVelociraptorIntegration,
) -> dict[str, Any]:
    if integration.retries_paused:
        return {"skipped": True, "reason": "retries_paused"}
    try:
        return poll_open_velociraptor_jobs(integration)
    except VelociraptorError as exc:
        integration.last_error = exc.plain_message[:8000]
        integration.save(update_fields=["last_error", "updated_at"])
        return {"skipped": False, "error": exc.plain_message}
    except Exception:
        logger.exception(
            "Velociraptor collection poll failed for org %s", integration.organization_id
        )
        message = "Could not poll Velociraptor collection status."
        integration.last_error = message
        integration.save(update_fields=["last_error", "updated_at"])
        return {"skipped": False, "error": message}
