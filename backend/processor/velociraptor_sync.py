"""Sync Velociraptor clients into Organization System rows (ticket D / ACs 19–24)."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.db.models import QuerySet
from django.utils import timezone as dj_timezone

from .edr_connectors.velociraptor.client import VelociraptorClient
from .edr_connectors.velociraptor.config import parse_api_client_yaml
from .integration_crypto import decrypt_secret
from .models import Organization, OrganizationVelociraptorIntegration, System

logger = logging.getLogger(__name__)

# AC 22: process clients in fixed-size batches; one clients() query for the estate.
CLIENT_SYNC_BATCH_SIZE = 500
# Streaming clients() once; no per-client or per-batch Velociraptor queries.
QUERIES_PER_CLIENT_BATCH = 0
CLIENTS_QUERY_NAME = "clients"

# AC 23: "recently seen" = last_seen within this window (inclusive at the boundary).
RECENTLY_SEEN_SECONDS = 10 * 60

# Cache lock so scheduled and manual syncs never overlap (AC 22).
SYNC_LOCK_KEY_PREFIX = "velociraptor-agent-sync"
SYNC_LOCK_TTL_SECONDS = 30 * 60

EMPTY_AGENTS_MESSAGE = "No agents were found on this Velociraptor server."

_OTHER_EDR_PLATFORMS = frozenset(
    {
        "CrowdStrike",
        "SentinelOne",
        "FortiEDR",
        "Forti EDR",
    }
)


class SyncLockBusy(RuntimeError):
    """Raised when another agent sync for this organization still holds the lock."""


def _sanitize_folder_name(name: str) -> str:
    sanitized = re.sub(r"[^\w\s-]", "", name or "")
    sanitized = sanitized.replace(" ", "_")
    return sanitized.strip("-") or "unnamed_system"


def sanitize_system_display_name(name: str) -> str:
    """Sanitize client-reported hostname for System.name (AC 21)."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", name or "").strip()
    cleaned = cleaned.strip("/\\")
    return cleaned[:200] or "unknown-host"


def map_velociraptor_os(raw: str | None) -> tuple[str, str]:
    """
    Map Velociraptor OS to System.os choice and a stable token.

    Returns (system_os_value, token) where token is windows|linux|darwin|unknown.
    Unknown stays unknown and is not defaulted to Windows (AC 21).
    """
    blob = (raw or "").strip().lower()
    if not blob:
        return "", "unknown"
    for needle, mapped in (
        ("windows", ("Windows", "windows")),
        ("linux", ("Linux", "linux")),
        ("darwin", ("macOS", "darwin")),
        ("macos", ("macOS", "darwin")),
        ("mac os", ("macOS", "darwin")),
        ("osx", ("macOS", "darwin")),
    ):
        if needle in blob:
            return mapped
    return "", "unknown"


def parse_last_seen_at(value: Any) -> datetime | None:
    """Parse last_seen_at from seconds, ms, µs, or ISO strings (AC 23)."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        ts = float(value)
        # Defensive unit detection: ns / µs / ms / seconds.
        if ts > 1e17:  # nanoseconds
            ts = ts / 1e9
        elif ts > 1e14:  # microseconds
            ts = ts / 1e6
        elif ts > 1e11:  # milliseconds
            ts = ts / 1e3
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.isdigit() or (text.replace(".", "", 1).isdigit() and text.count(".") < 2):
            try:
                return parse_last_seen_at(float(text))
            except ValueError:
                pass
        try:
            # Allow trailing Z.
            normalized = text.replace("Z", "+00:00")
            dt = datetime.fromisoformat(normalized)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def is_recently_seen(
    last_seen: datetime | None,
    *,
    now: datetime | None = None,
    window_seconds: int = RECENTLY_SEEN_SECONDS,
) -> bool:
    """True when last_seen is within the window (inclusive boundary)."""
    if last_seen is None:
        return False
    current = now or datetime.now(timezone.utc)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    age = current - last_seen
    return age <= timedelta(seconds=window_seconds)


def _sync_lock_key(organization_id: int) -> str:
    return f"{SYNC_LOCK_KEY_PREFIX}:{organization_id}"


def acquire_agent_sync_lock(organization_id: int) -> bool:
    return bool(
        cache.add(
            _sync_lock_key(organization_id),
            "1",
            timeout=SYNC_LOCK_TTL_SECONDS,
        )
    )


def release_agent_sync_lock(organization_id: int) -> None:
    cache.delete(_sync_lock_key(organization_id))


def _ensure_system_folders(case: Organization, system: System) -> None:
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
    logger.info("Velociraptor system folder created: %s", system_folder)


def _has_other_edr_link(meta: dict[str, Any]) -> bool:
    platform = str(meta.get("edr_platform") or "").strip()
    if platform in _OTHER_EDR_PLATFORMS:
        return True
    # A non-empty generic device id with a non-Velociraptor platform counts.
    if platform and platform.lower() != "velociraptor" and meta.get("edr_system_id"):
        return True
    return False


def _velociraptor_block(meta: dict[str, Any]) -> dict[str, Any]:
    block = meta.get("velociraptor")
    return dict(block) if isinstance(block, dict) else {}


def _client_fields(row: dict[str, Any]) -> dict[str, Any]:
    client_id = str(row.get("client_id") or row.get("ClientId") or "").strip()
    os_info = row.get("os_info") or row.get("osInfo") or {}
    if not isinstance(os_info, dict):
        os_info = {}
    hostname = str(
        os_info.get("hostname")
        or os_info.get("Hostname")
        or row.get("hostname")
        or row.get("Fqdn")
        or ""
    ).strip()
    os_raw = str(
        os_info.get("system") or os_info.get("System") or os_info.get("os") or row.get("os") or ""
    ).strip()
    labels_raw = row.get("labels") or row.get("Labels") or []
    if isinstance(labels_raw, str):
        labels = [labels_raw] if labels_raw.strip() else []
    elif isinstance(labels_raw, list):
        labels = [str(x) for x in labels_raw if str(x).strip()]
    else:
        labels = []
    last_seen_raw = (
        row.get("last_seen_at")
        or row.get("last_seen")
        or row.get("LastSeenAt")
        or row.get("last_seen_ts")
    )
    return {
        "client_id": client_id,
        "hostname": hostname,
        "os_raw": os_raw,
        "labels": labels,
        "last_seen_raw": last_seen_raw,
        "last_ip": _ip_without_port(str(row.get("last_ip") or row.get("LastIp") or "")),
    }


def _ip_without_port(value: str) -> str:
    """Return a bare IP from Velociraptor ``last_ip``.

    The server often reports the frontend session as ``address:port``.
    ``System.ip_address`` is a generic IP field and rejects that form.
    """
    raw = (value or "").strip()
    if not raw:
        return ""
    host = raw
    if raw.startswith("[") and "]" in raw:
        host = raw[1 : raw.index("]")]
    elif raw.count(":") == 1:
        host = raw.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return ""


def _build_match_indexes(
    systems: QuerySet[System] | list[System],
) -> tuple[dict[str, System], dict[str, System]]:
    """Build client_id and hostname indexes once (AC 20; avoid O(n²))."""
    by_client_id: dict[str, System] = {}
    by_hostname_unlinked: dict[str, System] = {}
    for system in systems:
        meta = system.system_metadata or {}
        vr = _velociraptor_block(meta)
        cid = str(vr.get("client_id") or "").strip()
        if cid:
            by_client_id[cid] = system
            continue
        hn = (system.hostname or system.name or "").strip().lower()
        if hn and hn not in by_hostname_unlinked:
            by_hostname_unlinked[hn] = system
    return by_client_id, by_hostname_unlinked


def _find_matching_system(
    *,
    client_id: str,
    hostname: str,
    by_client_id: dict[str, System],
    by_hostname_unlinked: dict[str, System],
) -> System | None:
    """
    Match by Velociraptor client_id first.

    Hostname fallback only for a System with no Velociraptor client_id.
    Same hostname with a different client_id makes a new System (AC 20).
    """
    if client_id and client_id in by_client_id:
        return by_client_id[client_id]
    hn = (hostname or "").strip().lower()
    if hn and hn in by_hostname_unlinked:
        return by_hostname_unlinked[hn]
    return None


def _stable_metadata_for_compare(meta: dict[str, Any]) -> dict[str, Any]:
    """Drop per-sync timestamps so identical client rows are not rewritten (AC 19)."""
    out = dict(meta)
    vr = _velociraptor_block(out)
    if vr:
        vr = dict(vr)
        vr.pop("last_sync_at", None)
        out["velociraptor"] = vr
    out.pop("last_edr_sync", None)
    return out


def _snapshot_for_compare(system: System) -> dict[str, Any]:
    return {
        "name": system.name,
        "hostname": system.hostname,
        "os": system.os,
        "os_version": system.os_version,
        "os_display_name": system.os_display_name,
        "ip_addresses": list(system.ip_addresses or []),
        "ip_address": system.ip_address,
        "system_info_source": system.system_info_source,
        "system_info_extracted": system.system_info_extracted,
        "status": system.status,
        "system_metadata": _stable_metadata_for_compare(system.system_metadata or {}),
    }


def _apply_client_to_system(
    *,
    case: Organization,
    system: System | None,
    fields: dict[str, Any],
    sync_at: datetime,
) -> tuple[System, bool, bool]:
    """
    Upsert one client onto a System.

    Returns (system, created, changed).
    """
    client_id = fields["client_id"]
    hostname = fields["hostname"]
    display_name = sanitize_system_display_name(hostname or client_id or "unknown-host")
    mapped_os, os_token = map_velociraptor_os(fields["os_raw"])
    last_seen = parse_last_seen_at(fields["last_seen_raw"])
    last_seen_iso = last_seen.isoformat() if last_seen else ""
    labels = list(fields["labels"])

    is_new = system is None
    if is_new:
        # Unknown OS must not become Windows (AC 21); blank is intentional.
        system = System(
            organization=case,
            name=display_name,
            os=mapped_os or "",
        )
        before = None
    else:
        before = _snapshot_for_compare(system)

    if is_new or not (system.name or "").strip():
        system.name = display_name
    system.hostname = hostname or system.hostname
    if mapped_os:
        system.os = mapped_os
    # Leave System.os unchanged when unknown on an existing row; blank on create.
    if is_new and not mapped_os:
        system.os = ""

    system.system_info_source = "edr_api"
    system.system_info_extracted = True

    if fields["last_ip"]:
        ips = list(system.ip_addresses or [])
        if fields["last_ip"] not in ips:
            ips = [fields["last_ip"], *ips]
        system.ip_addresses = ips
        if not system.ip_address:
            system.ip_address = fields["last_ip"]

    meta = dict(system.system_metadata or {})
    vr = _velociraptor_block(meta)
    vr.update(
        {
            "client_id": client_id,
            "hostname": hostname,
            "os": os_token,
            "os_raw": fields["os_raw"],
            "labels": labels,
            "last_seen_at": last_seen_iso,
            "last_sync_at": sync_at.isoformat(),
        }
    )
    meta["velociraptor"] = vr

    # Generic edr_* only when no other EDR owns this System (AC 20).
    # Velociraptor code never reads edr_system_id for matching.
    if not _has_other_edr_link(meta):
        meta["edr_platform"] = "Velociraptor"
        meta["edr_system_id"] = client_id
        meta["last_edr_sync"] = last_seen_iso or sync_at.isoformat()
        recently = is_recently_seen(last_seen, now=sync_at)
        meta["edr_online_state"] = "online" if recently else "offline"
        meta["edr_status"] = "Online" if recently else "Offline"
        has_evidence = bool(system.pk and system.files.exists())
        if not has_evidence:
            system.status = meta["edr_status"]

    system.system_metadata = meta

    changed = is_new or before != _snapshot_for_compare(system)
    if changed:
        system.save()
        if is_new:
            _ensure_system_folders(case, system)
        elif not (system.folder_path or "").strip():
            _ensure_system_folders(case, system)

    return system, is_new, changed


def _default_client_for_integration(
    integration: OrganizationVelociraptorIntegration,
) -> VelociraptorClient:
    yaml_plain = decrypt_secret(integration.api_client_yaml_encrypted)
    config = parse_api_client_yaml(yaml_plain)
    return VelociraptorClient(
        config,
        host=integration.server_address,
        port=int(integration.api_port),
        org_id=integration.velociraptor_org_id or "",
    )


def sync_velociraptor_agents(
    case: Organization,
    integration: OrganizationVelociraptorIntegration,
    *,
    client: VelociraptorClient | None = None,
    batch_size: int = CLIENT_SYNC_BATCH_SIZE,
    acquire_lock: bool = True,
) -> dict[str, Any]:
    """
    Pull clients from Velociraptor and upsert System rows.

    One allowlisted ``clients`` query; rows are applied in ``batch_size`` chunks.
    Never deletes Systems. Uses a cache lock when ``acquire_lock`` is True.
    """
    if integration.retries_paused:
        raise RuntimeError("Velociraptor sync is paused until credentials are fixed or verified.")

    org_id = case.id
    if acquire_lock and not acquire_agent_sync_lock(org_id):
        raise SyncLockBusy("A Velociraptor agent sync is already running for this organization.")

    created = 0
    updated = 0
    unchanged = 0
    query_count = 0
    batches = 0

    try:
        vr_client = client or _default_client_for_integration(integration)
        rows = vr_client.run_query(CLIENTS_QUERY_NAME)
        query_count = 1

        systems = list(System.objects.filter(organization=case))
        by_client_id, by_hostname_unlinked = _build_match_indexes(systems)
        sync_at = dj_timezone.now()

        # Normalize / filter once.
        clients: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            fields = _client_fields(row)
            if not fields["client_id"]:
                continue
            clients.append(fields)

        size = max(1, int(batch_size))
        for start in range(0, len(clients), size):
            chunk = clients[start : start + size]
            batches += 1
            # AC 22: no per-client or per-batch Velociraptor queries.
            for fields in chunk:
                matched = _find_matching_system(
                    client_id=fields["client_id"],
                    hostname=fields["hostname"],
                    by_client_id=by_client_id,
                    by_hostname_unlinked=by_hostname_unlinked,
                )
                system, is_new, changed = _apply_client_to_system(
                    case=case,
                    system=matched,
                    fields=fields,
                    sync_at=sync_at,
                )
                # Refresh indexes for subsequent clients in this run.
                by_client_id[fields["client_id"]] = system
                hn = (fields["hostname"] or "").strip().lower()
                if hn and hn in by_hostname_unlinked and by_hostname_unlinked[hn].pk == system.pk:
                    del by_hostname_unlinked[hn]

                if is_new:
                    created += 1
                elif changed:
                    updated += 1
                else:
                    unchanged += 1

        integration.last_sync_at = sync_at
        integration.last_error = ""
        integration.save(update_fields=["last_sync_at", "last_error", "updated_at"])

        from .velociraptor_alerts import link_unlinked_velociraptor_alerts

        alerts_linked = link_unlinked_velociraptor_alerts(case)

        return {
            "created": created,
            "updated": updated,
            "unchanged": unchanged,
            "alerts_linked": alerts_linked,
            "total": len(clients),
            "batches": batches,
            "batch_size": size,
            "query_count": query_count,
            "queries_per_batch": QUERIES_PER_CLIENT_BATCH,
            "last_sync_at": sync_at.isoformat(),
        }
    except Exception:
        raise
    finally:
        if acquire_lock:
            release_agent_sync_lock(org_id)


def list_velociraptor_agents(
    case: Organization,
    integration: OrganizationVelociraptorIntegration | None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Serialize Velociraptor-linked Systems for the Agents table (AC 23)."""
    current = now or datetime.now(timezone.utc)
    agents: list[dict[str, Any]] = []
    for system in System.objects.filter(organization=case).order_by("name", "id"):
        meta = system.system_metadata or {}
        vr = _velociraptor_block(meta)
        client_id = str(vr.get("client_id") or "").strip()
        if not client_id:
            continue
        last_seen = parse_last_seen_at(vr.get("last_seen_at"))
        os_token = str(vr.get("os") or "").strip() or "unknown"
        if os_token == "windows":
            os_label = "Windows"
        elif os_token == "linux":
            os_label = "Linux"
        elif os_token == "darwin":
            os_label = "macOS"
        else:
            os_label = "Unknown"
        labels = vr.get("labels") if isinstance(vr.get("labels"), list) else []
        hostname = str(vr.get("hostname") or system.hostname or system.name or "")
        agents.append(
            {
                "client_id": client_id,
                "hostname": hostname,
                "os": os_label,
                "os_token": os_token,
                "last_seen_at": last_seen.isoformat() if last_seen else None,
                "recently_seen": is_recently_seen(last_seen, now=current),
                "labels": [str(x) for x in labels],
                "system_id": system.id,
                "system_name": system.name,
                "last_sync_at": vr.get("last_sync_at") or None,
            }
        )

    last_sync = None
    if integration and integration.last_sync_at:
        last_sync = integration.last_sync_at.isoformat()

    return {
        "agents": agents,
        "count": len(agents),
        "last_sync_at": last_sync,
        "empty": len(agents) == 0,
        "empty_message": EMPTY_AGENTS_MESSAGE if not agents else "",
        "recently_seen_seconds": RECENTLY_SEEN_SECONDS,
    }


def count_velociraptor_synced_hosts(organization: Organization) -> int:
    count = 0
    for system in System.objects.filter(organization=organization).only("system_metadata"):
        vr = _velociraptor_block(system.system_metadata or {})
        if str(vr.get("client_id") or "").strip():
            count += 1
    return count
