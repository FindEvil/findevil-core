"""Decode Windows FirewallRules REG_SZ pipe-delimited values.

Path (SYSTEM hive)::

    {ControlSet}\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules

Value data example (synthetic)::

    v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|App=C:\\\\…\\\\agent.exe|Name=ExampleRMM|
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

PROTOCOL_NAMES: Dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

# Parameters = active policy; Defaults = WFAS rule store on some hosts.
FIREWALL_RULES_KEY_RE = re.compile(
    r"Services\\SharedAccess\\(?:Parameters|Defaults)\\FirewallPolicy\\FirewallRules$",
    re.IGNORECASE,
)

PROFILE_KEY_RE = re.compile(
    r"Services\\SharedAccess\\(?:Parameters|Defaults)\\FirewallPolicy\\"
    r"(DomainProfile|PrivateProfile|PublicProfile)$",
    re.IGNORECASE,
)

CONTROL_SET_RE = re.compile(r"^(ControlSet\d+)\\", re.IGNORECASE)
SELECT_CURRENT_RE = re.compile(
    r"(^|\\)Select$",
    re.IGNORECASE,
)

# Profile DWORD: 0=All, or bitmask Domain=1, Private=2, Public=4 (common)
PROFILE_ACTION_MAP = {
    "0": "Block",
    "1": "Allow",
    "Block": "Block",
    "Allow": "Allow",
}


def sanitize_firewall_text(value: Any) -> str:
    """Strip embedded nulls and whitespace from registry string values."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return value.replace("\x00", "").strip()


def is_firewall_rules_key(key_path: str) -> bool:
    return bool(key_path and FIREWALL_RULES_KEY_RE.search(key_path.replace("/", "\\")))


def is_firewall_profile_key(key_path: str) -> bool:
    return bool(key_path and PROFILE_KEY_RE.search(key_path.replace("/", "\\")))


def control_set_from_key_path(key_path: str) -> Optional[str]:
    if not key_path:
        return None
    m = CONTROL_SET_RE.match(key_path.replace("/", "\\"))
    return m.group(1) if m else None


def protocol_name(protocol: Any) -> Optional[str]:
    if protocol is None:
        return None
    try:
        n = int(protocol)
    except (TypeError, ValueError):
        return str(protocol) if protocol else None
    return PROTOCOL_NAMES.get(n, str(n))


def _parse_active(raw: Optional[str]) -> Optional[bool]:
    if raw is None or raw == "":
        return None
    u = raw.strip().upper()
    if u in ("TRUE", "1", "YES"):
        return True
    if u in ("FALSE", "0", "NO"):
        return False
    return None


def parse_firewall_rule_sz(
    data: str, *, value_name: str = "", key_path: str = ""
) -> Dict[str, Any]:
    """Parse a FirewallRules REG_SZ pipe string into structured fields."""
    text = sanitize_firewall_text(data)
    parts = [p for p in text.split("|") if p != ""]
    version: Optional[str] = None
    attrs: Dict[str, List[str]] = {}
    for part in parts:
        if "=" not in part:
            if part.lower().startswith("v") and version is None:
                version = part
            continue
        key, _, val = part.partition("=")
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        attrs.setdefault(key, []).append(val)

    def first(*names: str) -> Optional[str]:
        for name in names:
            vals = attrs.get(name)
            if vals:
                return vals[0]
        return None

    protocol_raw = first("Protocol")
    protocol_int: Optional[int] = None
    if protocol_raw is not None:
        try:
            protocol_int = int(protocol_raw)
        except (TypeError, ValueError):
            protocol_int = None

    local_addrs = list(attrs.get("LA4") or []) + list(attrs.get("LA6") or [])
    remote_addrs = list(attrs.get("RA4") or []) + list(attrs.get("RA6") or [])

    return {
        "rule_id": value_name or None,
        "version": version,
        "action": first("Action"),
        "active": _parse_active(first("Active")),
        "direction": first("Dir"),
        "protocol": protocol_int,
        "protocol_name": protocol_name(protocol_int if protocol_int is not None else protocol_raw),
        "profile": first("Profile"),
        "app": first("App"),
        "service": first("Svc"),
        "name": first("Name"),
        "desc": first("Desc"),
        "lport": first("LPort", "LPort2_10"),
        "rport": first("RPort", "RPort2_10"),
        "local_addrs": local_addrs,
        "remote_addrs": remote_addrs,
        "key_path": key_path or None,
        "value_name": value_name or None,
        "control_set": control_set_from_key_path(key_path) if key_path else None,
        "embed_ctxt": first("EmbedCtxt"),
    }


def firewall_enrichment_fields(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Keyword fields to attach on registry value docs at index time."""
    out: Dict[str, Any] = {}
    if parsed.get("action") is not None:
        out["fw_action"] = parsed["action"]
    if parsed.get("active") is not None:
        out["fw_active"] = parsed["active"]
    if parsed.get("direction") is not None:
        out["fw_dir"] = parsed["direction"]
    if parsed.get("protocol_name") is not None:
        out["fw_protocol"] = parsed["protocol_name"]
    if parsed.get("profile") is not None:
        out["fw_profile"] = parsed["profile"]
    if parsed.get("app") is not None:
        out["fw_app"] = parsed["app"]
    if parsed.get("service") is not None:
        out["fw_svc"] = parsed["service"]
    if parsed.get("name") is not None:
        out["fw_name"] = parsed["name"]
    if parsed.get("lport") is not None:
        out["fw_lport"] = parsed["lport"]
    if parsed.get("rport") is not None:
        out["fw_rport"] = parsed["rport"]
    return out


def parse_profile_value(value_name: str, data: str) -> Tuple[str, Any]:
    """Return (canonical_field, value) for a profile registry value."""
    name = sanitize_firewall_text(value_name)
    raw = sanitize_firewall_text(data)
    lower = name.lower()
    if lower == "enablefirewall":
        if raw in ("1", "true", "True", "TRUE"):
            return "enabled", True
        if raw in ("0", "false", "False", "FALSE"):
            return "enabled", False
        return "enabled", None
    if lower == "defaultinboundaction":
        return "default_inbound", PROFILE_ACTION_MAP.get(raw, raw or None)
    if lower == "defaultoutboundaction":
        return "default_outbound", PROFILE_ACTION_MAP.get(raw, raw or None)
    return name, raw or None


def profile_name_from_key_path(key_path: str) -> Optional[str]:
    m = PROFILE_KEY_RE.search((key_path or "").replace("/", "\\"))
    if not m:
        return None
    raw = m.group(1)
    # DomainProfile → Domain
    if raw.lower().endswith("profile"):
        return raw[: -len("Profile")]
    return raw


def prefer_control_set_rank(
    control_set: Optional[str], preferred: Optional[str]
) -> Tuple[int, str]:
    """Lower sort key is better. Preferred control set ranks 0."""
    cs = control_set or ""
    if preferred and cs.lower() == preferred.lower():
        return (0, cs.lower())
    return (1, cs.lower())
