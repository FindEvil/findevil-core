"""Detect which EDR providers are linked to a host."""

from __future__ import annotations

from processor.models import (
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    OrganizationVelociraptorIntegration,
    System,
)

PROVIDER_FALCON = "falcon"
PROVIDER_VELOCIRAPTOR = "velociraptor"
PROVIDER_SENTINELONE = "sentinelone"
PROVIDER_FORTIEDR = "fortiedr"

_ALL_PROVIDER_IDS = (
    PROVIDER_FALCON,
    PROVIDER_VELOCIRAPTOR,
    PROVIDER_SENTINELONE,
    PROVIDER_FORTIEDR,
)

_FORTI_PLATFORMS = frozenset({"FortiEDR", "Forti EDR"})


def velociraptor_client_id(meta: dict) -> str:
    block = meta.get("velociraptor")
    if not isinstance(block, dict):
        return ""
    return str(block.get("client_id") or "").strip()


def _velociraptor_client_id(meta: dict) -> str:
    """Backward-compatible alias."""
    return velociraptor_client_id(meta)


def providers_linked_to_system(system: System) -> list[str]:
    """Return provider ids linked to this host (org integration + host metadata)."""
    meta = dict(system.system_metadata or {})
    org = system.organization
    linked: list[str] = []

    platform = str(meta.get("edr_platform") or "").strip()
    device_id = str(meta.get("edr_system_id") or "").strip()

    if OrganizationFalconIntegration.objects.filter(organization=org).exists() and device_id:
        if platform in ("CrowdStrike", "Falcon") or platform.startswith("Crowd"):
            linked.append(PROVIDER_FALCON)

    if OrganizationVelociraptorIntegration.objects.filter(
        organization=org
    ).exists() and _velociraptor_client_id(meta):
        linked.append(PROVIDER_VELOCIRAPTOR)

    if (
        OrganizationSentinelOneIntegration.objects.filter(organization=org).exists()
        and platform == "SentinelOne"
        and device_id
    ):
        linked.append(PROVIDER_SENTINELONE)

    if platform in _FORTI_PLATFORMS and device_id:
        linked.append(PROVIDER_FORTIEDR)

    # Preserve stable ordering for UI and tests.
    return [pid for pid in _ALL_PROVIDER_IDS if pid in linked]
