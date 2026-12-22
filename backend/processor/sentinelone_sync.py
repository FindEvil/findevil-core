"""Sync SentinelOne agent inventory into Organization System rows."""

from __future__ import annotations

import logging
import os
import re

from django.conf import settings

from .edr_connectors.edr_ip_facts import (
    assign_adapter_rows,
    first_stored_ip,
    merge_network_metadata,
)
from .edr_connectors.sentinelone import SentinelOneConnector
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System

logger = logging.getLogger(__name__)

# When there is no CompressedFile yet, system.status reflects EDR connectivity.
EDR_IDLE_CONNECTIVITY_STATUSES = frozenset({"Online", "Offline", "Unknown", "Decommissioned"})


def _sanitize_folder_name(name: str) -> str:
    sanitized = re.sub(r"[^\w\s-]", "", name or "")
    sanitized = sanitized.replace(" ", "_")
    return sanitized.strip("-") or "unnamed_system"


def _map_s1_os(os_type: str, os_name: str) -> str:
    blob = f"{os_type} {os_name}".lower()
    if "windows" in blob:
        return "Windows"
    if "mac" in blob or "darwin" in blob or "osx" in blob:
        return "macOS"
    if "linux" in blob:
        return "Linux"
    return "Windows"


def _connectivity_label(std: dict, agent: dict) -> str:
    if std.get("is_decommissioned") or agent.get("isDecommissioned"):
        return "Decommissioned"
    network = str(std.get("network_status") or agent.get("networkStatus") or "").lower()
    if network in ("connected", "connect"):
        return "Online"
    if network in ("disconnected", "disconnect"):
        return "Offline"
    is_active = std.get("is_active")
    if is_active is False or str(agent.get("agentStatus") or "").lower() in (
        "inactive",
        "decommissioned",
    ):
        return "Offline"
    if is_active is True or str(agent.get("agentStatus") or "").lower() == "active":
        return "Online"
    return "Unknown"


def _ensure_system_folders(case: Organization, system: System) -> None:
    """Create on-disk folders for a system under the case (same as Falcon sync)."""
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


def _find_matching_system(case: Organization, agent_id: str, hostname: str) -> System | None:
    """
    Match by SentinelOne agent id first, then by hostname / display name.

    Hostname attach must not create a duplicate (AC 14).
    """
    if agent_id:
        for system in System.objects.filter(organization=case):
            meta = system.system_metadata or {}
            if meta.get("edr_system_id") == agent_id:
                return system
    hn = (hostname or "").strip().lower()
    if hn:
        for system in System.objects.filter(organization=case):
            if (system.hostname or "").strip().lower() == hn:
                return system
            if (system.name or "").strip().lower() == hn:
                return system
    return None


def sync_sentinelone_hosts(
    case: Organization,
    integration: OrganizationSentinelOneIntegration,
) -> dict:
    """
    Pull all agents from SentinelOne and upsert System rows for this org.

    Re-runs update existing rows (keyed by agent id). A manually created System
    with the same hostname is attached and not renamed (AC 14).

    Returns:
        dict with keys created, updated, total, expected_total
    """
    token = decrypt_secret(integration.api_token_encrypted)
    connector = SentinelOneConnector(
        integration.console_url,
        {"api_token": token},
        site_id=integration.site_id,
    )

    expected_total = connector.agents_count()
    agents = connector.list_all_agents()

    created = 0
    updated = 0

    for agent in agents:
        std = connector.agent_to_standard_info(agent)
        agent_id = str(std.get("system_id") or "").strip()
        hostname = (std.get("hostname") or "").strip()
        display_name = hostname or agent_id or "unknown-host"
        mapped_os = _map_s1_os(str(std.get("os_type") or ""), str(std.get("os_display_name") or ""))

        system = _find_matching_system(case, agent_id, hostname)
        is_new = system is None
        if is_new:
            system = System(organization=case, name=display_name, os=mapped_os)
        else:
            # AC 14: attach by hostname without renaming a manually created System.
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

        connectivity = _connectivity_label(std, agent)

        meta = dict(system.system_metadata or {})
        windows_users = list(std.get("windows_usernames") or [])
        primary_user = str(std.get("primary_windows_username") or "").strip()
        meta.update(
            {
                "edr_platform": "SentinelOne",
                "edr_system_id": agent_id,
                "edr_agent_uuid": std.get("agent_uuid") or meta.get("edr_agent_uuid") or "",
                "last_edr_sync": std.get("last_seen"),
                "edr_online_state": connectivity.lower(),
                "edr_sensor_status": std.get("status") or "",
                "edr_status": connectivity,
                "edr_agent_version": std.get("agent_version") or "",
                "edr_network_status": std.get("network_status") or "",
                "edr_os_arch": std.get("os_arch") or "",
                "edr_is_active": std.get("is_active"),
                "edr_is_decommissioned": bool(std.get("is_decommissioned")),
            }
        )
        if windows_users:
            meta["edr_windows_usernames"] = windows_users
        else:
            meta.pop("edr_windows_usernames", None)
        if primary_user:
            meta["edr_primary_username"] = primary_user
        else:
            meta.pop("edr_primary_username", None)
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
            system.status = connectivity

        system.save()

        if is_new:
            _ensure_system_folders(case, system)
            created += 1
        else:
            if not (system.folder_path or "").strip():
                _ensure_system_folders(case, system)
            updated += 1

    return {
        "created": created,
        "updated": updated,
        "total": len(agents),
        "expected_total": expected_total,
    }
