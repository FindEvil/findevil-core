"""Velociraptor integration audit helpers (AC 13).

Records who/when/organization/action and optional client_id/flow_id.
Never stores YAML, keys, certificates, or other secrets.
"""

from __future__ import annotations

import logging
from typing import Any

from processor.models import VelociraptorIntegrationAudit

logger = logging.getLogger(__name__)

_SECRET_KEYS = frozenset(
    {
        "api_client_yaml",
        "yaml",
        "client_private_key",
        "private_key",
        "client_cert",
        "ca_certificate",
        "certificate",
        "secret",
        "password",
        "token",
    }
)


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, value in details.items():
        key_l = str(key).lower()
        if key_l in _SECRET_KEYS or any(s in key_l for s in _SECRET_KEYS):
            continue
        if isinstance(value, str) and ("BEGIN " in value.upper() or "PRIVATE KEY" in value.upper()):
            continue
        clean[str(key)] = value
    return clean


def record_velociraptor_audit(
    *,
    organization_id: int,
    actor,
    action: str,
    client_id: str = "",
    flow_id: str = "",
    details: dict[str, Any] | None = None,
) -> VelociraptorIntegrationAudit:
    """Persist a non-secret audit row."""
    row = VelociraptorIntegrationAudit.objects.create(
        organization_id=organization_id,
        actor=actor if getattr(actor, "is_authenticated", False) else None,
        action=action,
        client_id=(client_id or "")[:128],
        flow_id=(flow_id or "")[:128],
        details=_sanitize_details(details),
    )
    logger.info(
        "Velociraptor audit action=%s organization_id=%s actor_id=%s",
        action,
        organization_id,
        getattr(actor, "id", None),
    )
    return row
