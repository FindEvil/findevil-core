"""CrowdStrike Falcon collection backend (wraps existing RTR job executor)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from processor.acquisition_job_service import execute_acquisition_job
from processor.models import AcquisitionJob, OrganizationFalconIntegration, System

from .audit import job_selection_audit_fields, record_collection_audit_event
from .base import CollectionBackend
from .types import CapabilityResult, CollectionPlan

if TYPE_CHECKING:
    from django.contrib.auth.models import User

EVENT_COLLECTION_START = "collection_start"


def _rtr_acquire_state(integration: OrganizationFalconIntegration) -> bool | None:
    """True/False when probed; None when capabilities were never recorded."""
    snapshot = integration.capabilities_snapshot or {}
    entries = snapshot.get("capabilities")
    if entries is None:
        return None
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("id") == "rtr_acquire":
            return bool(entry.get("available"))
    return None


class FalconCollectionBackend(CollectionBackend):
    provider_id = "falcon"

    def capability(self, system: System) -> CapabilityResult:
        meta = system.system_metadata or {}
        device_id = str(meta.get("edr_system_id") or "").strip()
        if not device_id:
            return CapabilityResult(
                state="not_supported",
                reason="This host has no CrowdStrike device ID. Sync hosts from Falcon first.",
            )

        integration = OrganizationFalconIntegration.objects.filter(
            organization=system.organization
        ).first()
        if not integration:
            return CapabilityResult(
                state="not_supported",
                reason="CrowdStrike Falcon is not configured for this organization.",
            )

        rtr_state = _rtr_acquire_state(integration)
        if rtr_state is False:
            return CapabilityResult(
                state="needs_permission",
                reason=(
                    "Falcon API client lacks Real Time Response permissions (rtr_acquire). "
                    "Verify integration capabilities and try again."
                ),
            )

        online_state = str(meta.get("edr_online_state") or "").strip().lower()
        if online_state and online_state != "online":
            return CapabilityResult(
                state="limited",
                reason=(
                    f"Host is not online (state: {online_state or 'unknown'}). "
                    "The endpoint must be online for Falcon file acquisition."
                ),
            )

        return CapabilityResult(state="supported", reason="")

    def start(
        self,
        job: AcquisitionJob,
        plan: CollectionPlan,
        *,
        actor: User | None = None,
        on_progress=None,
    ) -> dict[str, Any]:
        actor_label = job.trigger or AcquisitionJob.TRIGGER_MANUAL
        record_collection_audit_event(
            organization=job.organization,
            system=job.system,
            job=job,
            event_type=EVENT_COLLECTION_START,
            provider=self.provider_id,
            actor_user=actor or job.initiated_by,
            actor_label=actor_label,
            details={
                "profile_id": job.profile_id,
                "plan_supported": plan.supported_count,
                "plan_unsupported": plan.unsupported_count,
                **job_selection_audit_fields(job),
            },
        )
        return execute_acquisition_job(job.id, on_progress=on_progress)
