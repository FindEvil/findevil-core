"""SentinelOne Control-tier collection backend (endpoint File Fetch)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from processor.edr_connectors.sentinelone import FEATURE_FILE_FETCH, FEATURE_REMOTE_OPS_FORENSICS
from processor.filevault_edr_acquire import feature_reason_from_snapshot
from processor.models import AcquisitionJob, OrganizationSentinelOneIntegration, System
from processor.sentinelone_endpoint_file_fetch import execute_sentinelone_acquisition_job  # noqa: PLC0415

from .audit import job_selection_audit_fields, record_collection_audit_event
from .base import CollectionBackend
from .linked_providers import providers_linked_to_system
from .types import CapabilityResult, CollectionPlan

if TYPE_CHECKING:
    from django.contrib.auth.models import User

EVENT_COLLECTION_START = "collection_start"


def _sentinelone_tier(integration: OrganizationSentinelOneIntegration) -> str:
    snap = integration.capabilities_snapshot or {}
    tier = snap.get("tier")
    if isinstance(tier, str) and tier.strip():
        return tier.strip()
    return "Control"


class SentinelOneCollectionBackend(CollectionBackend):
    provider_id = "sentinelone"

    def capability(self, system: System) -> CapabilityResult:
        if self.provider_id not in providers_linked_to_system(system):
            return CapabilityResult(
                state="not_supported",
                reason="This host is not linked to SentinelOne.",
            )

        meta = system.system_metadata or {}
        agent_id = str(meta.get("edr_system_id") or "").strip()
        if not agent_id:
            return CapabilityResult(
                state="not_supported",
                reason="This host has no SentinelOne agent ID. Sync hosts from SentinelOne first.",
            )

        integration = OrganizationSentinelOneIntegration.objects.filter(
            organization=system.organization
        ).first()
        if not integration:
            return CapabilityResult(
                state="not_supported",
                reason="SentinelOne is not configured for this organization.",
            )

        unavailable = feature_reason_from_snapshot(
            integration.capabilities_snapshot,
            FEATURE_FILE_FETCH,
        )
        if unavailable:
            return CapabilityResult(state="needs_permission", reason=unavailable)

        forensics_block = feature_reason_from_snapshot(
            integration.capabilities_snapshot,
            FEATURE_REMOTE_OPS_FORENSICS,
        )
        tier = _sentinelone_tier(integration)
        notice = (
            f"SentinelOne {tier} uses File Fetch for saved profiles. "
            "Remote Ops Forensics is not used."
        )
        if forensics_block:
            notice = (
                f"SentinelOne {tier} uses File Fetch only; Remote Ops Forensics is not licensed "
                "on this tenant."
            )

        online_state = str(meta.get("edr_online_state") or "").strip().lower()
        if online_state and online_state != "online":
            return CapabilityResult(
                state="limited",
                reason=(f"Host is not online (state: {online_state or 'unknown'}). {notice}"),
            )

        return CapabilityResult(state="supported", reason=notice)

    def start(
        self,
        job: AcquisitionJob,
        plan: CollectionPlan,
        *,
        actor: User | None = None,
        on_progress=None,
    ) -> dict[str, Any]:
        record_collection_audit_event(
            organization=job.organization,
            system=job.system,
            job=job,
            event_type=EVENT_COLLECTION_START,
            provider=self.provider_id,
            actor_user=actor or job.initiated_by,
            actor_label=job.trigger or AcquisitionJob.TRIGGER_MANUAL,
            details={
                "profile_id": job.profile_id,
                "plan_supported": plan.supported_count,
                "plan_unsupported": plan.unsupported_count,
                **job_selection_audit_fields(job),
            },
        )
        return execute_sentinelone_acquisition_job(job.id, on_progress=on_progress)
