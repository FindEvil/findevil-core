"""Velociraptor capability probe and cache (AC 12 + Spec v3 ticket B).

Test/verify never call write functions — only allowlisted reads:
info, clients, alerts source, flows, plus probe reads via ``run_probe``.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from django.utils import timezone as dj_timezone

from processor.models import OrganizationVelociraptorIntegration

from .client import VelociraptorClient
from .config import ParsedApiClientConfig
from .errors import VelociraptorError, VelociraptorErrorKind
from .write_gate import (
    FEATURE_START_COLLECTIONS,
    StartCollectionsValue,
    interpret_self_user_roles,
    read_only_key_message,
)

logger = logging.getLogger(__name__)

CERT_EXPIRY_WARNING_DAYS = 30

FEATURE_AGENTS = "agents"
FEATURE_ALERTS = "alerts"
FEATURE_COLLECTIONS = "existing_collections"

PERMANENT_FAILURE_KINDS = frozenset(
    {
        VelociraptorErrorKind.CERTIFICATE_EXPIRED,
        VelociraptorErrorKind.PERMISSION_DENIED,
    }
)

_SNAPSHOT_KEYS = (
    "ok",
    "server_version",
    "server_name",
    "features",
    "capabilities",
    "limitations",
    "probe_error",
    "error_kind",
    "client_cert_expires_soon",
    "client_cert_not_after",
    "start_collections",
)


def _feature_row(
    *,
    feature_id: str,
    label: str,
    readable: bool,
    message: str = "",
) -> dict[str, Any]:
    return {
        "id": feature_id,
        "label": label,
        "readable": readable,
        "message": message
        or (
            ""
            if readable
            else f"{label} cannot be read with this API client. Check the reader,api role."
        ),
    }


def _start_collections_feature_row(
    value: StartCollectionsValue,
    *,
    api_client_name: str = "",
) -> dict[str, Any]:
    if value is True:
        return _feature_row(
            feature_id=FEATURE_START_COLLECTIONS,
            label="Start collections",
            readable=True,
        )
    if value is False:
        return _feature_row(
            feature_id=FEATURE_START_COLLECTIONS,
            label="Start collections",
            readable=False,
            message=read_only_key_message(api_client_name),
        )
    return _feature_row(
        feature_id=FEATURE_START_COLLECTIONS,
        label="Start collections",
        readable=False,
        message="Could not determine whether this API client can start collections.",
    )


def probe_start_collections(client: VelociraptorClient) -> StartCollectionsValue:
    """Probe investigator/collect rights via ``self_user``; never calls ``run_write``."""
    try:
        rows = client.run_probe("self_user")
    except VelociraptorError:
        return "unknown"
    return interpret_self_user_roles(rows)


def probe_live_capabilities(
    client: VelociraptorClient,
    *,
    config: ParsedApiClientConfig | None = None,
    api_client_name: str = "",
) -> dict[str, Any]:
    """Run read-only probes; never starts collections or other writes."""
    server_version = ""
    server_name = ""
    features: list[dict[str, Any]] = []

    # info()
    try:
        info_rows = client.run_query("info")
        if info_rows:
            row = info_rows[0]
            server_version = str(row.get("Version") or row.get("version") or "")
            server_name = str(row.get("Name") or row.get("name") or "")
        features.append(
            _feature_row(
                feature_id="info",
                label="Server info",
                readable=True,
            )
        )
    except VelociraptorError as exc:
        return {
            "ok": False,
            "server_version": "",
            "server_name": "",
            "error_kind": exc.kind.value,
            "error": exc.plain_message,
            "features": [],
            "capabilities": [],
            "limitations": [],
            "start_collections": "unknown",
            "client_cert_expires_soon": bool(config.client_cert_expires_soon if config else False),
            "client_cert_not_after": (config.client_cert_not_after.isoformat() if config else None),
        }

    # agents
    try:
        client.run_query("clients")
        features.append(_feature_row(feature_id=FEATURE_AGENTS, label="Agents", readable=True))
    except VelociraptorError as exc:
        features.append(
            _feature_row(
                feature_id=FEATURE_AGENTS,
                label="Agents",
                readable=False,
                message=exc.plain_message,
            )
        )

    # alerts
    try:
        now = datetime.now(timezone.utc)
        client.run_query(
            "alerts_source",
            {
                "Artifact": "Server.Internal.Alerts",
                "StartTime": str(int((now - timedelta(hours=1)).timestamp())),
                "EndTime": str(int(now.timestamp())),
            },
        )
        features.append(_feature_row(feature_id=FEATURE_ALERTS, label="Alerts", readable=True))
    except VelociraptorError as exc:
        features.append(
            _feature_row(
                feature_id=FEATURE_ALERTS,
                label="Alerts",
                readable=False,
                message=exc.plain_message,
            )
        )

    # existing collections (flows for a synthetic empty ClientId still exercises ACL)
    try:
        # Prefer probing with a known seed client when the fake/server returns one;
        # otherwise still call flows() — permission denied is the signal.
        clients = []
        try:
            clients = client.run_query("clients")
        except VelociraptorError:
            clients = []
        client_id = ""
        if clients:
            client_id = str(clients[0].get("client_id") or clients[0].get("ClientId") or "")
        client.run_query("flows", {"ClientId": client_id or "C.0000000000000000"})
        features.append(
            _feature_row(
                feature_id=FEATURE_COLLECTIONS,
                label="Existing collections",
                readable=True,
            )
        )
    except VelociraptorError as exc:
        features.append(
            _feature_row(
                feature_id=FEATURE_COLLECTIONS,
                label="Existing collections",
                readable=False,
                message=exc.plain_message,
            )
        )

    # start_collections (probe read only — never run_write)
    start_value = probe_start_collections(client)
    # Best-effort artifact_defs probe (read); failure does not change start_collections.
    try:
        client.run_probe("artifact_defs")
    except VelociraptorError:
        pass
    features.append(_start_collections_feature_row(start_value, api_client_name=api_client_name))

    readable_ids = [f["id"] for f in features if f.get("readable")]
    limitations = [
        f["message"]
        for f in features
        if not f.get("readable") and f.get("id") != "info" and f.get("message")
    ]

    return {
        "ok": True,
        "server_version": server_version,
        "server_name": server_name,
        "error_kind": "",
        "error": "",
        "features": features,
        "capabilities": readable_ids,
        "limitations": limitations,
        "start_collections": start_value,
        "client_cert_expires_soon": bool(config.client_cert_expires_soon if config else False),
        "client_cert_not_after": (config.client_cert_not_after.isoformat() if config else None),
    }


def build_capabilities_payload(
    integration: OrganizationVelociraptorIntegration,
    *,
    probe_live: bool,
    client_factory=None,
) -> dict[str, Any]:
    """Return cached snapshot or live probe result."""
    from processor.velociraptor_alerts import count_velociraptor_alerts
    from processor.velociraptor_sync import count_velociraptor_synced_hosts

    hosts_synced_count = count_velociraptor_synced_hosts(integration.organization)
    alerts_imported_count = count_velociraptor_alerts(integration.organization)
    base: dict[str, Any] = {
        "ok": False,
        "connected_at": (
            integration.connected_at.isoformat() if integration.connected_at else None
        ),
        "last_sync_at": (
            integration.last_sync_at.isoformat() if integration.last_sync_at else None
        ),
        "last_error": integration.last_error or "",
        "retries_paused": bool(integration.retries_paused),
        "server_address": integration.server_address,
        "api_port": integration.api_port,
        "api_client_name": integration.api_client_name,
        "hosts_synced_count": hosts_synced_count,
        "alerts_imported_count": alerts_imported_count,
        "last_alerts_sync_at": (
            integration.last_alerts_sync_at.isoformat() if integration.last_alerts_sync_at else None
        ),
        "features": [],
        "capabilities": [],
        "limitations": [],
        "start_collections": (integration.capabilities_snapshot or {}).get(
            "start_collections", "unknown"
        ),
        "probed_at": (
            integration.capabilities_probed_at.isoformat()
            if integration.capabilities_probed_at
            else None
        ),
        "cached": False,
    }

    if not probe_live and integration.capabilities_snapshot:
        cached = dict(integration.capabilities_snapshot)
        cached.update(
            {
                "connected_at": base["connected_at"],
                "last_sync_at": base["last_sync_at"],
                "last_error": base["last_error"],
                "retries_paused": base["retries_paused"],
                "server_address": base["server_address"],
                "api_port": base["api_port"],
                "api_client_name": base["api_client_name"],
                "hosts_synced_count": hosts_synced_count,
                "alerts_imported_count": alerts_imported_count,
                "last_alerts_sync_at": base["last_alerts_sync_at"],
                "cached": True,
                "probed_at": base["probed_at"],
            }
        )
        if "start_collections" not in cached:
            cached["start_collections"] = "unknown"
        return cached

    from processor.integration_crypto import decrypt_secret

    from .config import parse_api_client_yaml

    try:
        yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
        config = parse_api_client_yaml(yaml_plain)
    except (ValueError, VelociraptorError) as exc:
        base["ok"] = False
        base["probe_error"] = str(exc)
        return base

    factory = client_factory or _default_client_factory
    client = factory(config, integration)
    try:
        probe = probe_live_capabilities(
            client,
            config=config,
            api_client_name=integration.api_client_name or "",
        )
    except VelociraptorError as exc:
        base["ok"] = False
        base["probe_error"] = exc.plain_message
        base["error_kind"] = exc.kind.value
        base["start_collections"] = "unknown"
        return base

    base.update(probe)
    base["probed_at"] = dj_timezone.now().isoformat()
    base["cached"] = False
    return base


def refresh_and_store_capabilities(
    integration: OrganizationVelociraptorIntegration,
    *,
    client_factory=None,
) -> dict[str, Any]:
    """Live probe and persist a non-secret snapshot."""
    payload = build_capabilities_payload(
        integration, probe_live=True, client_factory=client_factory
    )
    snapshot = {key: payload.get(key) for key in _SNAPSHOT_KEYS if key in payload}
    integration.capabilities_snapshot = snapshot
    integration.capabilities_probed_at = dj_timezone.now()
    integration.save(update_fields=["capabilities_snapshot", "capabilities_probed_at"])
    return payload


def apply_write_permission_denied(
    integration: OrganizationVelociraptorIntegration,
) -> dict[str, str]:
    """Cache start_collections=false after a server PERMISSION_DENIED on write.

    Does **not** pause agent/alert sync (retries_paused stays unchanged).
    """
    from .write_gate import mark_start_collections, permission_denied_payload

    mark_start_collections(integration, False, save=True)
    return permission_denied_payload(integration)


def apply_permanent_failure(
    integration: OrganizationVelociraptorIntegration,
    exc: VelociraptorError,
) -> None:
    """Set last_error and pause retries for permanent failures (AC 14)."""
    integration.last_error = exc.plain_message
    if exc.kind in PERMANENT_FAILURE_KINDS:
        integration.retries_paused = True
    integration.save(update_fields=["last_error", "retries_paused", "updated_at"])


def clear_failure_state(integration: OrganizationVelociraptorIntegration) -> None:
    integration.last_error = ""
    integration.retries_paused = False
    integration.save(update_fields=["last_error", "retries_paused", "updated_at"])


def _default_client_factory(
    config: ParsedApiClientConfig,
    integration: OrganizationVelociraptorIntegration,
) -> VelociraptorClient:
    return VelociraptorClient(
        config,
        host=integration.server_address,
        port=int(integration.api_port),
        org_id=integration.velociraptor_org_id or "",
    )
