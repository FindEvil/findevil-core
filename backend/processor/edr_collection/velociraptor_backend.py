"""Velociraptor collection backend: translate + start via write gate (Spec v3 C1)."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from django.utils import timezone

from processor.edr_connectors.velociraptor.errors import VelociraptorError, VelociraptorErrorKind
from processor.edr_connectors.velociraptor.import_job import client_for_integration
from processor.edr_connectors.velociraptor.translate import (
    ARTIFACT_GENERIC_COLLECTORS_FILE,
    DEFAULT_TIMEOUT_SECONDS,
    SECOND_DRIVE_REASON,
    clamp_timeout_seconds,
    normalize_profile_path,
    translate_paths,
)
from processor.edr_connectors.velociraptor.write_gate import (
    cached_start_collections,
    read_only_key_message,
    require_start_collections,
)
from processor.models import AcquisitionJob, OrganizationVelociraptorIntegration, System

from .audit import job_selection_audit_fields, record_collection_audit_event
from .base import CollectionBackend
from .linked_providers import velociraptor_client_id
from .types import CapabilityResult, CollectionPlan, PlanStep

if TYPE_CHECKING:
    from django.contrib.auth.models import User

logger = logging.getLogger(__name__)

EVENT_COLLECTION_START = "collection_start"

_NO_CLIENT_ID = "This host has no Velociraptor client id. Sync hosts from Velociraptor first."
_NO_INTEGRATION = "Velociraptor is not configured for this organization."
_NO_SUPPORTED_STEPS = "No profile paths can be collected on Velociraptor for this host."


class VelociraptorCollectionBackend(CollectionBackend):
    provider_id = "velociraptor"

    def capability(self, system: System) -> CapabilityResult:
        client_id = velociraptor_client_id(dict(system.system_metadata or {}))
        if not client_id:
            return CapabilityResult(state="not_supported", reason=_NO_CLIENT_ID)

        integration = OrganizationVelociraptorIntegration.objects.filter(
            organization=system.organization
        ).first()
        if not integration:
            return CapabilityResult(state="not_supported", reason=_NO_INTEGRATION)

        start = cached_start_collections(integration)
        if start is False:
            return CapabilityResult(
                state="needs_permission",
                reason=read_only_key_message(integration.api_client_name),
            )
        if start == "unknown":
            return CapabilityResult(
                state="unknown",
                reason=(
                    "Could not determine whether this Velociraptor API client "
                    "can start collections. Try Re-check permissions, or start "
                    "and Find Evil Core will map the server response."
                ),
            )
        # Offline hosts are accepted: Velociraptor queues the flow server-side.
        return CapabilityResult(state="supported", reason="")

    def translate(self, plan: CollectionPlan) -> CollectionPlan:
        """Mark each step ok/unsupported using the pure path translator."""
        paths = [step.remote_path for step in plan.steps]
        max_file_size = plan.limits.max_file_size or 1
        _spec, normalized = translate_paths(paths, max_file_size=max_file_size)
        new_steps: list[PlanStep] = []
        for step, item in zip(plan.steps, normalized, strict=True):
            if item.status == "ok":
                new_steps.append(
                    PlanStep(
                        label=step.label,
                        remote_path=step.remote_path,
                        native=item.glob,
                        status="ok",
                    )
                )
            else:
                new_steps.append(
                    PlanStep(
                        label=step.label,
                        remote_path=step.remote_path,
                        native=step.native or step.remote_path,
                        status="unsupported",
                        reason=item.reason or SECOND_DRIVE_REASON,
                    )
                )
        return CollectionPlan(steps=new_steps, limits=plan.limits)

    def start(
        self,
        job: AcquisitionJob,
        plan: CollectionPlan,
        *,
        actor: User | None = None,
        on_progress=None,
    ) -> dict[str, Any]:
        _ = on_progress
        system = job.system
        client_id = velociraptor_client_id(dict(system.system_metadata or {}))
        if not client_id:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = _NO_CLIENT_ID
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": _NO_CLIENT_ID}

        integration = OrganizationVelociraptorIntegration.objects.filter(
            organization=job.organization
        ).first()
        if not integration:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = _NO_INTEGRATION
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": _NO_INTEGRATION}

        # Capability false → no call (raise before dialing).
        try:
            grant = require_start_collections(integration)
        except VelociraptorError as exc:
            message = exc.plain_message
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = message
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": message, "error_kind": exc.kind.value}

        translated = self.translate(plan)
        ok_paths = [step.remote_path for step in translated.steps if step.status == "ok"]
        if not ok_paths:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = _NO_SUPPORTED_STEPS
            job.plan = translated.to_dict()
            job.save(update_fields=["status", "error", "plan"])
            return {"success": False, "error": _NO_SUPPORTED_STEPS}

        max_file_size = int(
            plan.limits.max_file_size
            if plan.limits.max_file_size is not None
            else integration.max_file_bytes
        )
        max_bytes = int(
            plan.limits.max_bytes
            if plan.limits.max_bytes is not None
            else integration.max_collection_bytes
        )
        timeout = clamp_timeout_seconds(
            plan.limits.timeout_seconds
            if plan.limits.timeout_seconds is not None
            else DEFAULT_TIMEOUT_SECONDS
        )

        spec, _normalized = translate_paths(ok_paths, max_file_size=max_file_size)
        if spec is None:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = _NO_SUPPORTED_STEPS
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": _NO_SUPPORTED_STEPS}

        env_payload = spec.env_dict()
        artifacts = [ARTIFACT_GENERIC_COLLECTORS_FILE]
        write_env = {
            "ClientId": client_id,
            "ArtifactsJson": json.dumps(artifacts),
            "EnvJson": json.dumps(env_payload),
            "MaxBytes": str(max_bytes),
            "TimeoutSeconds": str(timeout),
        }

        try:
            client = client_for_integration(integration)
            # org_id is only set on the client when the connection has one.
            rows = client.run_write("collect_client", write_env, grant)
        except VelociraptorError as exc:
            if exc.kind == VelociraptorErrorKind.PERMISSION_DENIED:
                from processor.edr_connectors.velociraptor.capabilities import (
                    apply_write_permission_denied,
                )

                apply_write_permission_denied(integration)
                message = read_only_key_message(integration.api_client_name)
            else:
                message = exc.plain_message
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = message
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": message, "error_kind": exc.kind.value}
        except Exception as exc:
            logger.exception("Velociraptor collect_client failed for job %s", job.id)
            message = "Could not start the Velociraptor collection."
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = message
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": message, "detail": str(exc)[:200]}

        flow_id = _extract_flow_id(rows)
        if not flow_id:
            message = "Velociraptor did not return a flow id for the collection."
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = message
            job.save(update_fields=["status", "error"])
            return {"success": False, "error": message}

        now = timezone.now()
        job.status = AcquisitionJob.STATUS_RUNNING
        job.started_at = job.started_at or now
        job.provenance_client_id = client_id
        job.provenance_flow_id = flow_id
        job.provenance_artifacts = list(artifacts)
        job.plan = translated.to_dict()
        job.error = ""
        job.save(
            update_fields=[
                "status",
                "started_at",
                "provenance_client_id",
                "provenance_flow_id",
                "provenance_artifacts",
                "plan",
                "error",
            ]
        )

        actor_label = job.trigger or AcquisitionJob.TRIGGER_MANUAL
        record_collection_audit_event(
            organization=job.organization,
            system=system,
            job=job,
            event_type=EVENT_COLLECTION_START,
            provider=self.provider_id,
            actor_user=actor or job.initiated_by,
            actor_label=actor_label,
            details={
                "profile_id": job.profile_id,
                "flow_id": flow_id,
                "client_id": client_id,
                "artifact": ARTIFACT_GENERIC_COLLECTORS_FILE,
                "root": spec.root,
                "accessor": spec.accessor,
                "max_bytes": max_bytes,
                "timeout_seconds": timeout,
                "plan_supported": translated.supported_count,
                "plan_unsupported": translated.unsupported_count,
                **job_selection_audit_fields(job),
            },
        )
        return {
            "success": True,
            "status": job.status,
            "flow_id": flow_id,
            "client_id": client_id,
        }

    def poll(self, job: AcquisitionJob) -> dict[str, Any]:
        from processor.edr_connectors.velociraptor.collection_poll import (
            poll_open_velociraptor_jobs,
        )

        integration = OrganizationVelociraptorIntegration.objects.filter(
            organization=job.organization
        ).first()
        if not integration:
            return {"success": False, "error": _NO_INTEGRATION}
        if integration.retries_paused:
            return {
                "success": False,
                "error": "Velociraptor retries are paused for this organization.",
            }
        stats = poll_open_velociraptor_jobs(integration)
        job.refresh_from_db()
        return {"success": True, "status": job.status, "poll": stats}

    def cancel(self, job: AcquisitionJob, *, actor: User | None = None) -> dict[str, Any]:
        from processor.edr_connectors.velociraptor.collection_poll import (
            cancel_velociraptor_job,
        )

        integration = OrganizationVelociraptorIntegration.objects.filter(
            organization=job.organization
        ).first()
        if not integration:
            return {"success": False, "error": _NO_INTEGRATION}
        actor_label = (job.trigger or AcquisitionJob.TRIGGER_MANUAL) if actor is None else ""
        return cancel_velociraptor_job(
            job,
            integration,
            actor_user=actor,
            actor_label=actor_label,
        )


def plan_step_from_path(label: str, remote_path: str) -> PlanStep:
    """Helper for the pure planner: one Velociraptor step from a profile path."""
    item = normalize_profile_path(remote_path)
    if item.ok:
        return PlanStep(
            label=label,
            remote_path=remote_path,
            native=item.glob,
            status="ok",
        )
    return PlanStep(
        label=label,
        remote_path=remote_path,
        native=remote_path,
        status="unsupported",
        reason=item.reason,
    )


def _extract_flow_id(rows: list[dict[str, Any]]) -> str:
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for key in ("flow_id", "FlowId", "session_id", "SessionId"):
            value = str(row.get(key) or "").strip()
            if value:
                return value
    return ""
