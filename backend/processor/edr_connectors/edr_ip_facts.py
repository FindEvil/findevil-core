"""Flatten EDR IP values and shape adapter rows for Host sync.

SentinelOne sometimes returns ``inet`` as a list. Calling ``str()`` on that
list stores values like ``['172.16.5.10']``. These helpers expand lists,
tuples, and Python list-repr strings into IP strings, keep gateway-visible
and last-reported addresses as separate roles, and record adapter name and
MAC when the vendor sends them.

Host sync stores those roles on ``system_metadata`` as ``edr_external_ip``
and ``edr_last_ip_to_mgmt``. A missing vendor value removes a stale key.

``system_metadata['edr_network_interfaces']`` is the current vendor snapshot.
``System.network_interfaces`` is replaced only when it is empty or already an
EDR snapshot, so registry-parsed interfaces stay in place.
"""

from __future__ import annotations

import ast
import ipaddress
from typing import Any

# SentinelOne externalIp: address the agent uses to reach the console (egress).
GATEWAY_VISIBLE = "gateway_visible"
# SentinelOne lastIpToMgmt: last address that checked in to the management console.
LAST_REPORTED = "last_reported"
EDR_SOURCE = "edr_api"

_MAX_REPR_CHARS = 4096
_MAX_DEPTH = 4
_ROLE_KEYS = (GATEWAY_VISIBLE, LAST_REPORTED)


def is_ip_address(value: str) -> bool:
    """Return True when ``value`` is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def flatten_ip_value(value: Any, *, depth: int = 0) -> list[str]:
    """Return IP strings from a scalar, sequence, or Python list-repr string.

    Non-IP tokens are dropped. List-repr text such as ``['172.16.5.10']``
    is parsed and expanded instead of being stored as one string.
    """
    if depth > _MAX_DEPTH or value is None:
        return []
    if isinstance(value, (list, tuple)):
        found: list[str] = []
        for item in value:
            found.extend(flatten_ip_value(item, depth=depth + 1))
        return found
    if not isinstance(value, str):
        return []
    text = value.strip()
    if not text:
        return []
    if is_ip_address(text):
        return [text]
    parsed = _parse_sequence_repr(text)
    if parsed is None:
        return []
    return flatten_ip_value(parsed, depth=depth + 1)


def dedupe_ips(values: list[str]) -> list[str]:
    """Drop duplicate IP strings, keeping the first occurrence."""
    seen: set[str] = set()
    unique: list[str] = []
    for ip in values:
        if ip in seen:
            continue
        seen.add(ip)
        unique.append(ip)
    return unique


def first_stored_ip(entries: Any) -> str | None:
    """First valid IP in a stored list, if any."""
    if isinstance(entries, (list, tuple)):
        candidates = entries
    else:
        candidates = flatten_ip_value(entries)
    for entry in candidates:
        if isinstance(entry, str) and is_ip_address(entry):
            return entry.strip()
    return None


def sentinelone_network_facts(agent: dict[str, Any]) -> dict[str, Any]:
    """Flatten SentinelOne IPs and capture adapter name, MAC, and IP roles."""
    ips: list[str] = []
    for key in ("networkInterfaceInet", "lastIpToMgmt", "externalIp"):
        ips.extend(flatten_ip_value(agent.get(key)))

    adapters: list[dict[str, Any]] = []
    for interface in agent.get("networkInterfaces") or []:
        if not isinstance(interface, dict):
            continue
        iface_ips = flatten_ip_value(interface.get("inet"))
        iface_ips.extend(flatten_ip_value(interface.get("inet6")))
        iface_ips = dedupe_ips(iface_ips)
        ips.extend(iface_ips)
        name = str(interface.get("name") or "").strip()
        mac = str(interface.get("physical") or interface.get("mac_address") or "").strip()
        gateways = flatten_ip_value(interface.get("gatewayIp"))
        if not name and not mac and not iface_ips:
            continue
        adapters.append(_adapter_row(name, mac, iface_ips, gateways))

    roles: dict[str, str] = {}
    gateway = flatten_ip_value(agent.get("externalIp"))
    last_reported = flatten_ip_value(agent.get("lastIpToMgmt"))
    if gateway:
        roles[GATEWAY_VISIBLE] = gateway[0]
    if last_reported:
        roles[LAST_REPORTED] = last_reported[0]

    return {
        "ip_addresses": dedupe_ips(ips),
        "network_interfaces": adapters,
        "ip_roles": roles,
    }


def falcon_network_facts(device: dict[str, Any]) -> dict[str, Any]:
    """Flatten Falcon IPs and capture adapter name/MAC when the API sends them."""
    ips: list[str] = []
    ips.extend(flatten_ip_value(device.get("local_ip")))
    ips.extend(flatten_ip_value(device.get("external_ip")))

    adapters: list[dict[str, Any]] = []
    for interface in device.get("network_interfaces") or []:
        if not isinstance(interface, dict):
            continue
        iface_ips: list[str] = []
        for key in ("ip_address", "local_ip", "ip_addresses", "inet"):
            iface_ips.extend(flatten_ip_value(interface.get(key)))
        iface_ips = dedupe_ips(iface_ips)
        ips.extend(iface_ips)
        name = _first_text(
            interface,
            ("name", "interface_alias", "interface_description", "description"),
        )
        mac = _first_text(interface, ("mac_address", "physical", "mac"))
        if not name and not mac and not iface_ips:
            continue
        adapters.append(_adapter_row(name, mac, iface_ips, []))

    if not adapters:
        fallback = _falcon_device_adapter(device)
        if fallback is not None:
            adapters.append(fallback)

    roles: dict[str, str] = {}
    gateway = flatten_ip_value(device.get("external_ip"))
    if gateway:
        roles[GATEWAY_VISIBLE] = gateway[0]

    return {
        "ip_addresses": dedupe_ips(ips),
        "network_interfaces": adapters,
        "ip_roles": roles,
    }


def merge_network_metadata(
    meta: dict[str, Any],
    adapters: list[Any],
    ip_roles: dict[str, Any] | None = None,
    *,
    include_roles: bool,
) -> dict[str, Any]:
    """Copy ``meta`` and attach the current EDR adapter snapshot and optional roles."""
    merged = dict(meta)
    merged["edr_network_interfaces"] = [row for row in adapters if isinstance(row, dict)]
    if include_roles:
        cleaned: dict[str, str] = {}
        for key in _ROLE_KEYS:
            value = (ip_roles or {}).get(key)
            if isinstance(value, str) and is_ip_address(value):
                cleaned[key] = value.strip()
        merged["edr_ip_roles"] = cleaned
        _set_or_clear(merged, "edr_external_ip", cleaned.get(GATEWAY_VISIBLE))
        _set_or_clear(merged, "edr_last_ip_to_mgmt", cleaned.get(LAST_REPORTED))
    return merged


def assign_adapter_rows(system: Any, adapters: list[Any]) -> None:
    """Replace ``network_interfaces`` when the current rows are an EDR snapshot.

    Registry-parsed rows (any row without ``source='edr_api'``) are left as-is.
    Callers still store the vendor snapshot on ``system_metadata``.
    """
    snapshot = [row for row in adapters if isinstance(row, dict)]
    existing = system.network_interfaces or []
    if _edr_owned(existing):
        system.network_interfaces = snapshot


def rewrite_stored_ip_entries(entries: Any) -> tuple[list[Any], bool]:
    """Expand list-repr IP entries. Ordinary strings are left unchanged."""
    if isinstance(entries, str):
        parsed = _parse_sequence_repr(entries.strip())
        if parsed is None:
            return [entries], False
        return dedupe_ips(flatten_ip_value(parsed)), True
    if not isinstance(entries, list):
        return [], False

    rewritten: list[Any] = []
    changed = False
    for entry in entries:
        if isinstance(entry, str):
            parsed = _parse_sequence_repr(entry.strip())
            if parsed is None:
                rewritten.append(entry)
                continue
            changed = True
            rewritten.extend(flatten_ip_value(parsed))
            continue
        if isinstance(entry, (list, tuple)):
            changed = True
            rewritten.extend(flatten_ip_value(entry))
            continue
        rewritten.append(entry)
    if not changed:
        return entries, False
    return _dedupe_mixed(rewritten), True


def rewrite_interface_list(interfaces: Any) -> tuple[Any, bool]:
    """Expand list-repr strings inside adapter IP lists."""
    if not isinstance(interfaces, list):
        return interfaces, False
    changed = False
    rows: list[Any] = []
    for row in interfaces:
        if not isinstance(row, dict):
            rows.append(row)
            continue
        updated = dict(row)
        for key in ("ip_addresses", "dhcp_ip_addresses"):
            if key not in updated:
                continue
            rewritten, did = rewrite_stored_ip_entries(updated.get(key))
            if did:
                updated[key] = rewritten
                changed = True
        rows.append(updated)
    if not changed:
        return interfaces, False
    return rows, True


def cleanup_system_network_fields(system: Any) -> dict[str, Any]:
    """Return model fields to write when this System still has list-repr IPs.

    The dict is empty when nothing needs to change. Role strings are restored
    only when the stored value itself is a list-repr or sequence of IPs.
    """
    updates: dict[str, Any] = {}
    new_ips, ips_changed = rewrite_stored_ip_entries(system.ip_addresses)
    if ips_changed:
        updates["ip_addresses"] = new_ips
        if not system.ip_address:
            primary = first_stored_ip(new_ips)
            if primary:
                updates["ip_address"] = primary

    new_interfaces, interfaces_changed = rewrite_interface_list(system.network_interfaces)
    if interfaces_changed:
        updates["network_interfaces"] = new_interfaces

    meta = dict(system.system_metadata or {})
    meta_changed = False
    if "edr_network_interfaces" in meta:
        snapshot, did = rewrite_interface_list(meta.get("edr_network_interfaces"))
        if did:
            meta["edr_network_interfaces"] = snapshot
            meta_changed = True
    roles = meta.get("edr_ip_roles")
    if isinstance(roles, dict):
        cleaned = dict(roles)
        roles_changed = False
        for key in _ROLE_KEYS:
            raw = roles.get(key)
            restored = _restore_role_ip(raw)
            if restored is None:
                continue
            if restored:
                cleaned[key] = restored
            else:
                cleaned.pop(key, None)
            roles_changed = True
        if roles_changed:
            meta["edr_ip_roles"] = {key: value for key, value in cleaned.items() if value}
            meta_changed = True
    for key in ("edr_external_ip", "edr_last_ip_to_mgmt"):
        restored = _restore_role_ip(meta.get(key))
        if restored is None:
            continue
        if restored:
            meta[key] = restored
        else:
            meta.pop(key, None)
        meta_changed = True
    if meta_changed:
        updates["system_metadata"] = meta
    return updates


def _adapter_row(
    name: str,
    mac: str,
    ips: list[str],
    gateways: list[str],
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "name": name,
        "description": name,
        "mac_address": mac,
        "ip_addresses": dedupe_ips(ips),
        "source": EDR_SOURCE,
    }
    if gateways:
        row["default_gateways"] = dedupe_ips(gateways)
    return row


def _falcon_device_adapter(device: dict[str, Any]) -> dict[str, Any] | None:
    """One adapter row from the Hosts device entity when no interface list exists.

    Falcon ``/devices/entities/devices/v1`` has no ``network_interfaces`` array.
    It does send ``mac_address`` (and sometimes ``connection_mac_address``) plus
    ``local_ip``. The device record has no adapter name.
    """
    mac = _first_text(device, ("mac_address", "connection_mac_address"))
    ips = flatten_ip_value(device.get("local_ip"))
    if not mac and not ips:
        return None
    return _adapter_row("", mac, ips, [])


def _set_or_clear(meta: dict[str, Any], key: str, value: str | None) -> None:
    if value:
        meta[key] = value
    else:
        meta.pop(key, None)


def _first_text(record: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _edr_owned(interfaces: list[Any]) -> bool:
    if not interfaces:
        return True
    return all(isinstance(row, dict) and row.get("source") == EDR_SOURCE for row in interfaces)


def _parse_sequence_repr(text: str) -> list[Any] | tuple[Any, ...] | None:
    """Parse a Python list or tuple repr. Anything else returns None."""
    if len(text) > _MAX_REPR_CHARS:
        return None
    if len(text) < 2 or text[0] not in "[(" or text[-1] not in "])":
        return None
    try:
        parsed = ast.literal_eval(text)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return None
    if isinstance(parsed, (list, tuple)):
        return parsed
    return None


def _dedupe_mixed(values: list[Any]) -> list[Any]:
    seen: set[str] = set()
    unique: list[Any] = []
    for item in values:
        if isinstance(item, str):
            if item in seen:
                continue
            seen.add(item)
        unique.append(item)
    return unique


def _restore_role_ip(raw: Any) -> str | None:
    """Return a repaired role IP, or None when ``raw`` is already a plain value.

    An empty string means the list-repr contained no IP and the role should drop.
    """
    if isinstance(raw, (list, tuple)):
        flattened = flatten_ip_value(raw)
        return flattened[0] if flattened else ""
    if isinstance(raw, str):
        parsed = _parse_sequence_repr(raw.strip())
        if parsed is None:
            return None
        flattened = flatten_ip_value(parsed)
        return flattened[0] if flattened else ""
    return None
