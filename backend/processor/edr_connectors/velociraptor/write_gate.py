"""Capability grant and read-only key messaging (Spec v3 ticket B / ADR 0019)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from processor.models import OrganizationVelociraptorIntegration

from .errors import VelociraptorError, VelociraptorErrorKind

StartCollectionsValue = Literal[True, False, "unknown"]

FEATURE_START_COLLECTIONS = "start_collections"


@dataclass(frozen=True)
class CapabilityGrant:
    """Opaque proof that start_collections was allowed when checked.

    Only ``require_start_collections`` constructs this. ``run_write`` refuses
    any other object.
    """

    integration_id: int
    purpose: str = FEATURE_START_COLLECTIONS


def read_only_key_message(api_client_name: str | None = None) -> str:
    """Plain upgrade text when the API client cannot start collections."""
    name = (api_client_name or "").strip() or "<api-client-name>"
    return (
        "Your Velociraptor API client is read-only. Starting collections needs "
        "the investigator and api roles. On the Velociraptor server run: "
        f"velociraptor --config server.config.yaml acl grant {name} "
        "--role investigator,api — then restart the Velociraptor server and "
        "press Re-check permissions. (This replaces that user's current roles, "
        "so keep api in the list. Your key file stays the same.) Alternatively, "
        "generate a new key with --role investigator,api and use Replace."
    )


def permission_denied_payload(integration: OrganizationVelociraptorIntegration) -> dict[str, str]:
    """API body for a 403 when start_collections is false or denied by the server."""
    return {
        "error": read_only_key_message(integration.api_client_name),
        "error_kind": VelociraptorErrorKind.PERMISSION_DENIED.value,
    }


def cached_start_collections(
    integration: OrganizationVelociraptorIntegration,
) -> StartCollectionsValue:
    snap = integration.capabilities_snapshot or {}
    value = snap.get("start_collections")
    if value is True:
        return True
    if value is False:
        return False
    return "unknown"


def require_start_collections(
    integration: OrganizationVelociraptorIntegration,
) -> CapabilityGrant:
    """Return a grant when the cached capability is true or unknown.

    Unknown allows a live attempt so a successful write can refresh the cache;
    false refuses without dialing Velociraptor.
    """
    value = cached_start_collections(integration)
    if value is False:
        raise VelociraptorError(
            VelociraptorErrorKind.PERMISSION_DENIED,
            read_only_key_message(integration.api_client_name),
        )
    return CapabilityGrant(integration_id=int(integration.id))


def interpret_self_user_roles(rows: list[dict[str, Any]]) -> StartCollectionsValue:
    """Map ``user(user=whoami())`` rows to start_collections true/false/unknown."""
    if not rows:
        return "unknown"
    row = rows[0] if isinstance(rows[0], dict) else {}
    roles_raw = row.get("roles") if "roles" in row else row.get("Roles")
    roles: set[str] = set()
    if isinstance(roles_raw, str):
        roles = {roles_raw.strip().lower()}
    elif isinstance(roles_raw, (list, tuple, set)):
        roles = {str(item).strip().lower() for item in roles_raw if str(item).strip()}

    perms_raw = (
        row.get("permissions")
        or row.get("Permissions")
        or row.get("effective_permissions")
        or row.get("EffectivePermissions")
        or []
    )
    perms: set[str] = set()
    if isinstance(perms_raw, str):
        perms = {perms_raw.strip().upper()}
    elif isinstance(perms_raw, (list, tuple, set)):
        perms = {str(item).strip().upper() for item in perms_raw if str(item).strip()}

    if "investigator" in roles or "COLLECT_CLIENT" in perms:
        return True
    if roles or perms:
        return False
    return "unknown"


def mark_start_collections(
    integration: OrganizationVelociraptorIntegration,
    value: StartCollectionsValue,
    *,
    save: bool = True,
) -> None:
    """Update cached start_collections without pausing sync retries."""
    snap = dict(integration.capabilities_snapshot or {})
    snap["start_collections"] = value
    features = list(snap.get("features") or [])
    label = "Start collections"
    message = (
        ""
        if value is True
        else (
            read_only_key_message(integration.api_client_name)
            if value is False
            else "Could not determine whether this API client can start collections."
        )
    )
    feature_row = {
        "id": FEATURE_START_COLLECTIONS,
        "label": label,
        "readable": value is True,
        "available": value is True,
        "message": message,
    }
    replaced = False
    new_features: list[dict[str, Any]] = []
    for row in features:
        if isinstance(row, dict) and row.get("id") == FEATURE_START_COLLECTIONS:
            new_features.append(feature_row)
            replaced = True
        elif isinstance(row, dict):
            new_features.append(row)
    if not replaced:
        new_features.append(feature_row)
    snap["features"] = new_features
    caps = list(snap.get("capabilities") or [])
    if value is True and FEATURE_START_COLLECTIONS not in caps:
        caps = list(caps) + [FEATURE_START_COLLECTIONS]
    if value is not True:
        caps = [c for c in caps if c != FEATURE_START_COLLECTIONS]
    snap["capabilities"] = caps
    integration.capabilities_snapshot = snap
    if save:
        integration.save(update_fields=["capabilities_snapshot", "updated_at"])


def assert_cancel_flow_in_job_table(*, client_id: str, flow_id: str) -> None:
    """Refuse cancel_flow unless Find Evil Core recorded the flow on an acquisition job."""
    from processor.models import AcquisitionJob

    cid = (client_id or "").strip()
    fid = (flow_id or "").strip()
    if not cid or not fid:
        raise VelociraptorError(
            VelociraptorErrorKind.QUERY_NOT_ALLOWED,
            "Cancel requires a client id and flow id from a Find Evil Core acquisition job.",
        )
    exists = AcquisitionJob.objects.filter(
        provider=AcquisitionJob.PROVIDER_VELOCIRAPTOR,
        provenance_client_id=cid,
        provenance_flow_id=fid,
    ).exists()
    if not exists:
        raise VelociraptorError(
            VelociraptorErrorKind.QUERY_NOT_ALLOWED,
            "Cancel is only allowed for collections started from Find Evil Core.",
        )
