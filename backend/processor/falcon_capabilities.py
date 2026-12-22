"""CrowdStrike Falcon integration capability discovery and caching."""

from __future__ import annotations

from typing import Any

from django.utils import timezone

from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_crypto import decrypt_secret, mask_client_id
from .models import Organization, OrganizationFalconIntegration, System


def count_falcon_synced_hosts(organization: Organization) -> int:
    """Count Systems imported from CrowdStrike for this organization."""
    count = 0
    for system in System.objects.filter(organization=organization).only("system_metadata"):
        meta = system.system_metadata or {}
        if meta.get("edr_platform") == "CrowdStrike":
            count += 1
    return count


def build_capabilities_payload(
    integration: OrganizationFalconIntegration,
    *,
    probe_live: bool,
) -> dict[str, Any]:
    """
    Return capability snapshot for an integration.

    When probe_live is False and a cached snapshot exists, returns cached data
    merged with current DB sync fields.
    """
    base: dict[str, Any] = {
        "oauth_ok": False,
        "connected_at": (
            integration.connected_at.isoformat() if integration.connected_at else None
        ),
        "last_sync_at": (
            integration.last_sync_at.isoformat() if integration.last_sync_at else None
        ),
        "last_error": integration.last_error or "",
        "api_region": getattr(integration, "api_region", "") or "",
        "api_base_url": integration.api_base_url,
        "client_id_masked": mask_client_id(integration.client_id),
        "hosts_synced_count": count_falcon_synced_hosts(integration.organization),
        "permissions": [],
        "capabilities": [],
        "limitations": [
            "Scope list is inferred by API probes; Falcon does not expose configured OAuth scopes.",
            "Subscription bundle (Go/Pro/Enterprise) cannot be read directly from the API.",
        ],
        "probed_at": (
            integration.capabilities_probed_at.isoformat()
            if integration.capabilities_probed_at
            else None
        ),
        "cached": False,
    }

    if not probe_live and integration.capabilities_snapshot:
        cached = dict(integration.capabilities_snapshot)
        cached["connected_at"] = base["connected_at"]
        cached["last_sync_at"] = base["last_sync_at"]
        cached["last_error"] = base["last_error"]
        cached["api_region"] = base["api_region"]
        cached["api_base_url"] = base["api_base_url"]
        cached["hosts_synced_count"] = base["hosts_synced_count"]
        cached["cached"] = True
        cached["probed_at"] = base["probed_at"]
        return cached

    try:
        secret_plain = decrypt_secret(integration.client_secret_encrypted)
    except ValueError as exc:
        base["oauth_ok"] = False
        base["probe_error"] = str(exc)
        return base

    connector = CrowdStrikeConnector(
        integration.api_base_url,
        {"client_id": integration.client_id, "client_secret": secret_plain},
    )
    probe_result = connector.probe_integration_capabilities()
    base.update(probe_result)
    base["probed_at"] = timezone.now().isoformat()
    base["cached"] = False
    return base


def refresh_and_store_capabilities(integration: OrganizationFalconIntegration) -> dict[str, Any]:
    """Run live probes and persist snapshot on the integration row."""
    payload = build_capabilities_payload(integration, probe_live=True)
    snapshot = {
        key: payload.get(key)
        for key in (
            "oauth_ok",
            "permissions",
            "capabilities",
            "limitations",
            "probe_error",
        )
        if key in payload
    }
    integration.capabilities_snapshot = snapshot
    integration.capabilities_probed_at = timezone.now()
    integration.save(update_fields=["capabilities_snapshot", "capabilities_probed_at"])
    return payload
