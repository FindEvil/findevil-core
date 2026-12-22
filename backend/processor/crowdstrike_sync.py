"""Sync CrowdStrike Falcon host inventory into Organization System rows."""

from __future__ import annotations

import logging
import os
import re

from django.conf import settings

from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .edr_connectors.edr_ip_facts import (
    assign_adapter_rows,
    first_stored_ip,
    merge_network_metadata,
)
from .falcon_crypto import decrypt_secret
from .models import Organization, OrganizationFalconIntegration, System

logger = logging.getLogger(__name__)

# When there is no CompressedFile yet, system.status reflects Falcon online-state (not pipeline).
EDR_IDLE_CONNECTIVITY_STATUSES = frozenset({"Online", "Offline", "Unknown"})


def _sanitize_folder_name(name: str) -> str:
    sanitized = re.sub(r"[^\w\s-]", "", name or "")
    sanitized = sanitized.replace(" ", "_")
    return sanitized.strip("-") or "unnamed_system"


def _map_falcon_platform_to_os(platform_name: str) -> str:
    p = (platform_name or "").lower()
    if "windows" in p:
        return "Windows"
    if "mac" in p or "darwin" in p:
        return "macOS"
    if "linux" in p:
        return "Linux"
    return "Windows"


def _ensure_system_folders(case: Organization, system: System) -> None:
    """Create on-disk folders for a system under the case (same as add_system)."""
    sanitized_name = _sanitize_folder_name(system.name)
    case_folder = os.path.join(settings.MEDIA_ROOT, case.folder_path)
    system_folder = os.path.join(case_folder, sanitized_name)
    folder_number = 1
    original_system_folder = system_folder
    while os.path.exists(system_folder):
        system_folder = f"{original_system_folder}_{folder_number}"
        folder_number += 1
    os.makedirs(system_folder, exist_ok=True)
    os.makedirs(os.path.join(system_folder, "raw"), exist_ok=True)
    os.makedirs(os.path.join(system_folder, "acquisitions"), exist_ok=True)
    system.folder_path = os.path.relpath(system_folder, case_folder)
    system.save(update_fields=["folder_path"])
    logger.info("System folder created: %s", system_folder)


def _find_matching_system(case: Organization, device_id: str, hostname: str) -> System | None:
    for s in System.objects.filter(organization=case):
        meta = s.system_metadata or {}
        if meta.get("edr_system_id") == device_id:
            return s
    hn = (hostname or "").strip().lower()
    if hn:
        for s in System.objects.filter(organization=case):
            if (s.hostname or "").strip().lower() == hn:
                return s
            if (s.name or "").strip().lower() == hn:
                return s
    return None


def sync_falcon_hosts(case: Organization, integration: OrganizationFalconIntegration) -> dict:
    """
    Pull all devices from Falcon and upsert System rows for this case.

    Returns:
        dict with keys created, updated, total
    """
    secret = decrypt_secret(integration.client_secret_encrypted)
    connector = CrowdStrikeConnector(
        integration.api_base_url,
        {"client_id": integration.client_id, "client_secret": secret},
    )
    if not connector.authenticate():
        raise RuntimeError(
            "Falcon authentication failed (check client ID, secret, and API base URL)."
        )

    devices = connector.list_all_devices()
    device_ids = [str(d.get("device_id") or "").strip() for d in devices if d.get("device_id")]
    online_map = connector.get_online_states(device_ids)

    created = 0
    updated = 0

    for device in devices:
        std = connector.device_to_standard_info(device)
        device_id = std.get("system_id") or ""
        hostname = (std.get("hostname") or "").strip()
        display_name = hostname or device_id or "unknown-host"
        platform_name = device.get("platform_name") or ""
        mapped_os = _map_falcon_platform_to_os(platform_name)

        system = _find_matching_system(case, device_id, hostname)
        is_new = system is None
        if is_new:
            system = System(organization=case, name=display_name, os=mapped_os)
        else:
            system.name = display_name or system.name
            system.os = mapped_os

        system.hostname = hostname or system.hostname
        system.os_version = std.get("os_version") or system.os_version
        system.os_display_name = std.get("os_display_name") or system.os_display_name
        system.ip_addresses = std.get("ip_addresses") or system.ip_addresses or []
        adapters = list(std.get("network_interfaces") or [])
        assign_adapter_rows(system, adapters)
        system.domain = std.get("domain") or system.domain
        system.system_info_source = "edr_api"
        system.system_info_extracted = True

        sensor_status = (device.get("status") or "").strip()
        online_state = (online_map.get(device_id) or "unknown").lower()
        if online_state not in ("online", "offline", "unknown"):
            online_state = "unknown"
        connectivity_label = {
            "online": "Online",
            "offline": "Offline",
            "unknown": "Unknown",
        }[online_state]

        meta = dict(system.system_metadata or {})
        meta.update(
            {
                "edr_platform": "CrowdStrike",
                "edr_system_id": device_id,
                "last_edr_sync": std.get("last_seen"),
                "edr_online_state": online_state,
                "edr_sensor_status": sensor_status,
                # User-facing connectivity (not Falcon host-record "status" like normal)
                "edr_status": connectivity_label,
            }
        )
        system.system_metadata = merge_network_metadata(
            meta,
            adapters,
            std.get("ip_roles"),
            include_roles=True,
        )

        if not system.ip_address:
            primary = first_stored_ip(system.ip_addresses)
            if primary:
                system.ip_address = primary

        has_evidence = bool(system.pk and system.files.exists())
        if not has_evidence:
            system.status = connectivity_label

        system.save()

        if is_new:
            _ensure_system_folders(case, system)
            created += 1
        else:
            if not (system.folder_path or "").strip():
                _ensure_system_folders(case, system)
            updated += 1

    return {"created": created, "updated": updated, "total": len(devices)}
