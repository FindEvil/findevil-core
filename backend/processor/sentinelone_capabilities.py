"""SentinelOne integration capability discovery, expiry, and caching."""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Optional

from django.utils import timezone

from .edr_connectors.sentinelone import SentinelOneConnector
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System

EXPIRY_UNKNOWN = "expiry_unknown"
EXPIRY_OK = "ok"
EXPIRY_WARN_30 = "warning_30"
EXPIRY_WARN_7 = "warning_7"
EXPIRY_EXPIRED = "expired"


def count_sentinelone_synced_hosts(organization: Organization) -> int:
    """Count Systems imported from SentinelOne for this organization."""
    count = 0
    for system in System.objects.filter(organization=organization).only("system_metadata"):
        meta = system.system_metadata or {}
        if meta.get("edr_platform") in ("SentinelOne", "SentinelOneConnector"):
            count += 1
    return count


def expiry_status_from_dates(
    expires_at,
    *,
    now=None,
) -> str:
    """Classify token expiry for UI warnings."""
    if expires_at is None:
        return EXPIRY_UNKNOWN
    now = now or timezone.now()
    if expires_at <= now:
        return EXPIRY_EXPIRED
    remaining = expires_at - now
    if remaining <= timedelta(days=7):
        return EXPIRY_WARN_7
    if remaining <= timedelta(days=30):
        return EXPIRY_WARN_30
    return EXPIRY_OK


def apply_token_details(
    integration: OrganizationSentinelOneIntegration,
    details: dict[str, Any],
) -> str:
    """
    Persist created/expires timestamps when the vendor call succeeds.

    On failure, keep previous dates and report expiry_unknown.
    """
    if details.get("ok") and details.get("token_expires_at") is not None:
        integration.token_created_at = details.get("token_created_at")
        integration.token_expires_at = details.get("token_expires_at")
        integration.save(update_fields=["token_created_at", "token_expires_at", "updated_at"])
        return expiry_status_from_dates(integration.token_expires_at)
    return (
        expiry_status_from_dates(integration.token_expires_at)
        if integration.token_expires_at
        else EXPIRY_UNKNOWN
    )


def connector_for_integration(
    integration: OrganizationSentinelOneIntegration,
    *,
    token_plain: Optional[str] = None,
) -> SentinelOneConnector:
    if token_plain is None:
        token_plain = decrypt_secret(integration.api_token_encrypted)
    return SentinelOneConnector(
        integration.console_url,
        {"api_token": token_plain},
        site_id=integration.site_id,
    )


def read_and_store_token_expiry(
    integration: OrganizationSentinelOneIntegration,
    *,
    connector: Optional[SentinelOneConnector] = None,
) -> str:
    """Call api-token-details and update stored dates. Returns expiry status."""
    conn = connector or connector_for_integration(integration)
    # Stop hammering when already expired.
    current = expiry_status_from_dates(integration.token_expires_at)
    if current == EXPIRY_EXPIRED:
        return EXPIRY_EXPIRED
    details = conn.fetch_token_details()
    return apply_token_details(integration, details)


def build_capabilities_payload(
    integration: OrganizationSentinelOneIntegration,
    *,
    probe_live: bool,
) -> dict[str, Any]:
    """Return capability snapshot, optionally probing live (GET-only preflight)."""
    expiry = expiry_status_from_dates(integration.token_expires_at)
    base: dict[str, Any] = {
        "connected": True,
        "connected_at": (
            integration.connected_at.isoformat() if integration.connected_at else None
        ),
        "last_sync_at": (
            integration.last_sync_at.isoformat() if integration.last_sync_at else None
        ),
        "last_error": integration.last_error or "",
        "selection": integration.selection,
        "console_url": integration.console_url,
        "site_id": integration.site_id,
        "site_name": integration.site_name or "",
        "token_created_at": (
            integration.token_created_at.isoformat() if integration.token_created_at else None
        ),
        "token_expires_at": (
            integration.token_expires_at.isoformat() if integration.token_expires_at else None
        ),
        "token_expiry_status": expiry,
        "hosts_synced_count": count_sentinelone_synced_hosts(integration.organization),
        "tier": None,
        "remote_shell_availability": None,
        "features": [],
        "probed_at": (
            integration.capabilities_probed_at.isoformat()
            if integration.capabilities_probed_at
            else None
        ),
        "cached": False,
    }

    if not probe_live and integration.capabilities_snapshot:
        cached = dict(integration.capabilities_snapshot)
        for key in (
            "connected_at",
            "last_sync_at",
            "last_error",
            "selection",
            "console_url",
            "site_id",
            "site_name",
            "token_created_at",
            "token_expires_at",
            "token_expiry_status",
            "hosts_synced_count",
        ):
            cached[key] = base[key]
        cached["cached"] = True
        cached["probed_at"] = base["probed_at"]
        return cached

    if expiry == EXPIRY_EXPIRED:
        base["connected"] = False
        base["probe_error"] = "token expired"
        base["features"] = list((integration.capabilities_snapshot or {}).get("features") or [])
        return base

    try:
        connector = connector_for_integration(integration)
    except ValueError as exc:
        base["connected"] = False
        base["probe_error"] = str(exc)
        return base

    preflight = connector.run_preflight()
    base["tier"] = preflight.get("tier")
    base["remote_shell_availability"] = preflight.get("remote_shell_availability")
    base["features"] = preflight.get("features") or []
    if not preflight.get("ok"):
        base["probe_error"] = preflight.get("error") or "Preflight failed."
    base["probed_at"] = timezone.now().isoformat()
    base["cached"] = False
    return base


def refresh_and_store_capabilities(
    integration: OrganizationSentinelOneIntegration,
    *,
    refresh_expiry: bool = True,
) -> dict[str, Any]:
    """
    Refresh token expiry (optional) and run GET-only preflight; persist snapshot.

    Daily refresh and Sync now both use this path.
    """
    if refresh_expiry:
        status = read_and_store_token_expiry(integration)
        integration.refresh_from_db(fields=["token_created_at", "token_expires_at", "updated_at"])
        if status == EXPIRY_EXPIRED:
            payload = build_capabilities_payload(integration, probe_live=False)
            payload["token_expiry_status"] = EXPIRY_EXPIRED
            payload["connected"] = False
            payload["probe_error"] = "token expired"
            # Keep prior snapshot; do not hammer the API.
            return payload

    payload = build_capabilities_payload(integration, probe_live=True)
    snapshot = {
        key: payload.get(key)
        for key in (
            "connected",
            "tier",
            "remote_shell_availability",
            "features",
            "probe_error",
        )
        if key in payload
    }
    integration.capabilities_snapshot = snapshot
    integration.capabilities_probed_at = timezone.now()
    integration.save(
        update_fields=["capabilities_snapshot", "capabilities_probed_at", "updated_at"]
    )
    return payload


def sync_sentinelone_capabilities(
    integration: OrganizationSentinelOneIntegration,
) -> dict[str, Any]:
    """
    Daily / post-save path: refresh expiry + capabilities.

    Inventory upsert is handled by ``sync_sentinelone_hosts`` / Sync now (AC 14).
    """
    expiry = expiry_status_from_dates(integration.token_expires_at)
    if expiry == EXPIRY_EXPIRED:
        integration.last_error = "token expired"
        integration.save(update_fields=["last_error", "updated_at"])
        return {
            "ok": False,
            "error": "token expired",
            "token_expiry_status": EXPIRY_EXPIRED,
        }

    payload = refresh_and_store_capabilities(integration, refresh_expiry=True)
    if payload.get("token_expiry_status") == EXPIRY_EXPIRED:
        integration.last_error = "token expired"
        integration.save(update_fields=["last_error", "updated_at"])
        return {
            "ok": False,
            "error": "token expired",
            "token_expiry_status": EXPIRY_EXPIRED,
            "capabilities": payload,
        }

    integration.last_sync_at = timezone.now()
    integration.last_error = ""
    integration.save(update_fields=["last_sync_at", "last_error", "updated_at"])
    return {
        "ok": True,
        "token_expiry_status": payload.get("token_expiry_status"),
        "capabilities": payload,
        "last_sync_at": integration.last_sync_at.isoformat(),
    }
