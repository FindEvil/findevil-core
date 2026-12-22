"""Forensic topology enrichment for Network Diagram views.

Aggregates parsed forensic artifacts (Amcache, SRUM, Registry Firewall Rules,
RDP policy & TSC MRU, User Access Logging, Detection Findings, and Investigation
Leads) to enrich hosts with services, applications, risk signals, and
cross-host relationship edges.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from processor.firewall_inventory import (
    case_name_filter,
    resolve_case_names_for_es,
    wildcard_key_path_suffix,
)
from processor.identity_artifacts import get_es_client
from processor.models import InvestigationLead
from processor.parsers.amcache.indexing import AMCACHE_INDEX
from processor.parsers.detection.findings_es import FINDINGS_INDEX_ALIAS
from processor.parsers.registry.firewall_rules import parse_firewall_rule_sz

logger = logging.getLogger(__name__)

# Leading acquisition timestamp prefix like "20260909153636-HOSTNAME"
_TIMESTAMP_PREFIX_RE = re.compile(r"^\d{14}-(.+)$")

# Cap graph overlay nodes so large orgs stay legible on the canvas
MAX_SHARED_SERVICE_NODES = 18
MAX_SHARED_APP_NODES = 24
MAX_PER_HOST_SERVICES = 60
MAX_PER_HOST_APPS = 120

_CATEGORY_RULES: List[Tuple[str, Tuple[str, ...]]] = [
    (
        "rmm_remote",
        (
            "screenconnect",
            "connectwise",
            "anydesk",
            "teamviewer",
            "splashtop",
            "rustdesk",
            "vnc",
            "tightvnc",
            "ultravnc",
            "realvnc",
            "logmein",
            "goto",
            "bomgar",
            "beyondtrust",
            "kaseya",
            "datto",
            "ninja",
            "atera",
            "meshagent",
            "meshcentral",
            "tailscale",
            "zerotier",
            "ngrok",
            "cloudflare",
            "rmm",
            "mstsc",
            "rdp",
            "ssh",
            "putty",
            "winscp",
            "filezilla",
        ),
    ),
    (
        "security_edr",
        (
            "crowdstrike",
            "falcon",
            "sentinelone",
            "defender",
            "cylance",
            "carbonblack",
            "sophos",
            "symantec",
            "mcafee",
            "trellix",
            "trend micro",
            "eset",
            "malwarebytes",
            "sysmon",
            "wazuh",
            "velociraptor",
            "osquery",
        ),
    ),
    (
        "database",
        (
            "sql",
            "postgres",
            "mysql",
            "mariadb",
            "oracle",
            "mongodb",
            "redis",
            "sqlite",
        ),
    ),
    (
        "web_server",
        (
            "iis",
            "w3svc",
            "nginx",
            "apache",
            "httpd",
            "caddy",
            "tomcat",
            "traefik",
        ),
    ),
    (
        "identity_directory",
        (
            "active directory",
            "ntds",
            "kerberos",
            "netlogon",
            "adfs",
            "entra",
            "okta",
            "duo",
        ),
    ),
    (
        "browser",
        (
            "chrome",
            "msedge",
            "edge",
            "firefox",
            "brave",
            "opera",
            "safari",
        ),
    ),
    (
        "admin_tool",
        (
            "powershell",
            "pwsh",
            "psexec",
            "wmic",
            "winrm",
            "mmc",
            "rsat",
            "7-zip",
            "7z",
            "python",
            "git",
            "vscode",
            "visual studio",
            "wireshark",
            "nmap",
            "sysinternals",
            "procexp",
            "procmon",
        ),
    ),
]


def strip_acquisition_prefix(name: str) -> str:
    """Strip leading ``YYYYMMDDHHMMSS-`` acquisition prefix from a system name."""
    cleaned = (name or "").strip()
    if not cleaned:
        return ""
    match = _TIMESTAMP_PREFIX_RE.match(cleaned)
    return match.group(1).strip() if match else cleaned


def canonical_system_key(system: Any) -> str:
    """Return a normalized canonical key for deduplicating System acquisitions."""
    raw = (getattr(system, "hostname", "") or getattr(system, "name", "") or "").strip()
    stripped = strip_acquisition_prefix(raw)
    return stripped.lower() or f"system-{getattr(system, 'id', 0)}"


def canonical_system_display_name(system: Any) -> str:
    """Return clean display hostname without leading acquisition timestamp."""
    raw = (getattr(system, "hostname", "") or getattr(system, "name", "") or "").strip()
    return strip_acquisition_prefix(raw) or f"System-{getattr(system, 'id', '')}"


def infer_system_node_type(system: Any, roles: Optional[Sequence[str]] = None) -> str:
    """Resolve system node type cleanly, falling back on OS metadata before 'workstation'."""
    roles = roles or []
    if getattr(system, "is_domain_controller", False) or "domain_controller" in roles:
        return "domain_controller"
    sys_type = (getattr(system, "system_type", "") or "").strip().lower()
    if sys_type in ("domain_controller", "server", "workstation"):
        return sys_type
    os_name = (getattr(system, "os_display_name", "") or getattr(system, "os", "") or "").lower()
    if "server" in os_name:
        return "server"
    return "workstation"


def sanitize_forensic_timestamp(value: Any) -> Optional[str]:
    """Filter bogus epoch timestamps (e.g. year 1620 FILETIME artifacts) and normalize ISO."""
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        normalized = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.year < 1980 or dt.year > 2100:
            return None
        return dt.isoformat()
    except (ValueError, TypeError):
        return raw if len(raw) >= 4 and raw[:4].isdigit() and 1980 <= int(raw[:4]) <= 2100 else None


def classify_app_or_service(name: str, path: str = "", vendor: str = "") -> str:
    """Categorize an application or service for visual grouping and triage signal."""
    haystack = f"{name} {path} {vendor}".lower()
    for category, keywords in _CATEGORY_RULES:
        if any(kw in haystack for kw in keywords):
            return category
    return "application"


def is_public_ip(value: str) -> bool:
    """Return True when ``value`` is a publicly routable IPv4/IPv6 address."""
    raw = (value or "").strip()
    if not raw:
        return False
    try:
        addr = ipaddress.ip_address(raw)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


def extract_public_ips(ips: Iterable[str]) -> List[str]:
    """Return sorted publicly routable IPs from an iterable of IP strings."""
    return sorted({ip.strip() for ip in ips if ip and is_public_ip(ip)})


def extract_host_interfaces(systems: Iterable[Any]) -> List[Dict[str, Any]]:
    """Aggregate deduplicated NIC summaries (IPs, gateway, DNS, DHCP) for a host."""
    interfaces_out: List[Dict[str, Any]] = []
    seen: set[Tuple[str, Tuple[str, ...]]] = set()
    for system in systems:
        for iface in getattr(system, "network_interfaces", None) or []:
            if not isinstance(iface, dict):
                continue
            ips = sorted(
                {
                    str(ip).strip()
                    for ip in (iface.get("ip_addresses") or [])
                    + (iface.get("dhcp_ip_addresses") or [])
                    if ip and str(ip).strip()
                }
            )
            desc = str(iface.get("description") or iface.get("name") or "Network Adapter").strip()
            mac = str(iface.get("mac_address") or iface.get("mac") or "").strip() or None
            gateways = [
                str(g).strip()
                for g in (iface.get("default_gateways") or [])
                if g and str(g).strip()
            ]
            dns = [str(d).strip() for d in (iface.get("dns_servers") or []) if d and str(d).strip()]
            dhcp_server = str(iface.get("dhcp_server") or "").strip() or None
            if not ips and not gateways and not dns and not mac:
                continue
            dedup_key = (desc.lower(), tuple(ips))
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            interfaces_out.append(
                {
                    "description": desc,
                    "mac_address": mac,
                    "ip_addresses": ips,
                    "gateways": gateways,
                    "dns_servers": dns,
                    "dhcp_server": dhcp_server,
                    "dhcp_enabled": bool(iface.get("dhcp_enabled")),
                }
            )
    return interfaces_out


def _system_es_aliases(system: Any) -> List[str]:
    aliases: List[str] = []
    for attr in ("es_system_name", "name", "hostname", "folder_path"):
        val = getattr(system, attr, None)
        if isinstance(val, str) and val.strip():
            aliases.append(val.strip().lower())
    stripped = canonical_system_display_name(system).lower()
    if stripped:
        aliases.append(stripped)
    return list(dict.fromkeys(aliases))


def _match_system_alias(es_system_name: str, alias_map: Dict[str, str]) -> Optional[str]:
    key = (es_system_name or "").strip().lower()
    if not key:
        return None
    if key in alias_map:
        return alias_map[key]
    stripped = strip_acquisition_prefix(key).lower()
    return alias_map.get(stripped)


def _safe_search(es: Any, index: str, body: Dict[str, Any]) -> List[Dict[str, Any]]:
    try:
        resp = es.search(
            index=index,
            body=body,
            ignore_unavailable=True,
            allow_no_indices=True,
        )
        return [h.get("_source") or {} for h in resp.get("hits", {}).get("hits", [])]
    except Exception:
        logger.debug(
            "Network enrichment ES query skipped/failed for index=%s", index, exc_info=True
        )
        return []


def _query_firewall_services(
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Return {canonical_key: {service_key: service_dict}} from inbound firewall rules."""
    out: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    hits = _safe_search(
        es,
        "registry",
        {
            "size": 2500,
            "_source": ["system_name", "value_name", "data", "key_path"],
            "query": {
                "bool": {
                    "filter": [
                        case_name_filter(case_names),
                        {"term": {"type": "value"}},
                        {
                            "bool": {
                                "should": [
                                    wildcard_key_path_suffix(
                                        r"Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
                                    ),
                                    wildcard_key_path_suffix(
                                        r"Services\SharedAccess\Defaults\FirewallPolicy\FirewallRules"
                                    ),
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            },
        },
    )
    for src in hits:
        canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
        if not canon:
            continue
        parsed = parse_firewall_rule_sz(
            str(src.get("data") or ""),
            value_name=str(src.get("value_name") or ""),
            key_path=str(src.get("key_path") or ""),
        )
        if not parsed:
            continue
        if (parsed.get("action") or "").lower() != "allow":
            continue
        direction = (parsed.get("direction") or "").lower()
        if direction != "in":
            continue
        lport = str(parsed.get("lport") or "").strip()
        app_path = str(parsed.get("app") or "").strip()
        raw_name = str(parsed.get("name") or "").strip()
        # Skip noisy "@...-12345" or "ms-resource:..." Windows resource strings unless they carry a real app/port
        is_resource_str = raw_name.startswith("@") or raw_name.lower().startswith("ms-resource:")
        display_name = raw_name if raw_name and not is_resource_str else ""
        if not display_name and app_path:
            display_name = app_path.rsplit("\\", 1)[-1]
        if not display_name and lport:
            display_name = f"Port {lport}"
        if not display_name:
            continue
        proto = str(parsed.get("protocol_name") or "").upper()
        port_label = f"{proto}/{lport}" if (proto and lport) else (lport or proto)
        svc_key = f"{display_name.lower()}|{port_label.lower()}"
        out[canon][svc_key] = {
            "name": display_name,
            "port": lport or None,
            "protocol": proto or None,
            "direction": "Inbound",
            "app_path": app_path or None,
            "profile": parsed.get("profile") or None,
            "source": "Firewall",
            "category": classify_app_or_service(display_name, app_path),
        }
    return out


def _query_rdp_artifacts(
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, List[Dict[str, Any]]]]:
    """Return (rdp_listeners_by_canon, rdp_outbound_by_canon) from registry identity docs."""
    listeners: Dict[str, Dict[str, Any]] = {}
    outbound: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    hits = _safe_search(
        es,
        "registry",
        {
            "size": 1000,
            "_source": [
                "identity_doc_type",
                "system_name",
                "f_deny_ts_connections",
                "rdp_port",
                "host",
                "username_hint",
                "last_write",
            ],
            "query": {
                "bool": {
                    "filter": [
                        case_name_filter(case_names),
                        {"terms": {"identity_doc_type": ["host_rdp_policy", "tsc_destination"]}},
                    ]
                }
            },
        },
    )
    seen_tsc: set[Tuple[str, str]] = set()
    for src in hits:
        canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
        if not canon:
            continue
        doc_type = src.get("identity_doc_type")
        if doc_type == "host_rdp_policy":
            if src.get("f_deny_ts_connections") == 0:
                port = str(src.get("rdp_port") or 3389)
                listeners[canon] = {
                    "name": "Remote Desktop (RDP)",
                    "port": port,
                    "protocol": "TCP",
                    "direction": "Inbound",
                    "app_path": "TermService",
                    "source": "Registry Policy",
                    "category": "rmm_remote",
                }
        elif doc_type == "tsc_destination":
            host = str(src.get("host") or "").strip()
            if not host:
                continue
            dedup_key = (canon, host.lower())
            if dedup_key in seen_tsc:
                continue
            seen_tsc.add(dedup_key)
            outbound[canon].append(
                {
                    "target_host": host,
                    "username_hint": src.get("username_hint") or None,
                    "last_write": sanitize_forensic_timestamp(src.get("last_write")),
                }
            )
    return listeners, outbound


def _query_amcache_apps(
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Return {canon: {app_key: app_dict}} from Amcache programs and binaries."""
    out: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    hits = _safe_search(
        es,
        AMCACHE_INDEX,
        {
            "size": 3000,
            "_source": ["system_name", "package", "file", "unmapped.product_name"],
            "query": {"bool": {"filter": [case_name_filter(case_names)]}},
        },
    )
    for src in hits:
        canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
        if not canon:
            continue
        pkg = src.get("package") or {}
        file_obj = src.get("file") or {}
        unmapped = src.get("unmapped") or {}

        name = (
            str(pkg.get("name") or "").strip()
            or str(unmapped.get("product_name") or "").strip()
            or str(file_obj.get("name") or "").strip()
        )
        if not name:
            continue
        vendor = (
            str(pkg.get("vendor_name") or "").strip()
            or str(file_obj.get("company_name") or "").strip()
        )
        # Skip noisy Microsoft Windows OS inbox files when we only got a bare exe without package
        if (
            not pkg.get("name")
            and "microsoft" in vendor.lower()
            and "operating system" in name.lower()
        ):
            continue

        version = str(pkg.get("version") or file_obj.get("version") or "").strip() or None
        path = str(file_obj.get("path") or "").strip() or None
        app_key = name.lower()
        existing = out[canon].get(app_key)
        if existing:
            if not existing.get("vendor") and vendor:
                existing["vendor"] = vendor
            if not existing.get("version") and version:
                existing["version"] = version
            if not existing.get("path") and path:
                existing["path"] = path
            continue

        out[canon][app_key] = {
            "name": name,
            "vendor": vendor or None,
            "version": version,
            "path": path,
            "source": "Amcache",
            "network_active": False,
            "bytes_sent": 0,
            "bytes_received": 0,
            "category": classify_app_or_service(name, path or "", vendor),
        }
    return out


def _query_srum_apps(
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Return network-active apps from SRUM per canonical host."""
    out: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    hits = _safe_search(
        es,
        "srum",
        {
            "size": 2000,
            "_source": ["system_name", "process", "unmapped.srum"],
            "query": {"bool": {"filter": [case_name_filter(case_names)]}},
        },
    )
    for src in hits:
        canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
        if not canon:
            continue
        proc = src.get("process") or {}
        proc_file = proc.get("file") or {}
        srum_data = (src.get("unmapped") or {}).get("srum") or {}
        app_path = str(proc_file.get("path") or srum_data.get("app_name") or "").strip()
        proc_name = str(proc.get("name") or "").strip()
        if not proc_name and app_path:
            proc_name = app_path.rsplit("\\", 1)[-1]
        if not proc_name:
            continue
        sent = int(srum_data.get("bytes_sent") or 0)
        recvd = int(srum_data.get("bytes_received") or 0)
        key = proc_name.lower()
        entry = out[canon].setdefault(
            key,
            {
                "name": proc_name,
                "vendor": None,
                "version": None,
                "path": app_path or None,
                "source": "SRUM",
                "network_active": (sent + recvd) > 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "category": classify_app_or_service(proc_name, app_path),
            },
        )
        entry["bytes_sent"] += sent
        entry["bytes_received"] += recvd
        if (entry["bytes_sent"] + entry["bytes_received"]) > 0:
            entry["network_active"] = True
    return out


def _query_ual_activity(
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Tuple[Dict[str, Dict[str, Dict[str, Any]]], Dict[str, List[Dict[str, Any]]]]:
    """Return (ual_services_by_canon, ual_clients_by_canon) from User Access Logging."""
    services: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    clients: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    hits = _safe_search(
        es,
        "useraccesslogging",
        {
            "size": 1500,
            "_source": [
                "system_name",
                "src_endpoint",
                "ip_address",
                "dns_hostname",
                "role_description",
                "unmapped",
                "count",
                "total_accesses",
                "authenticated_user",
            ],
            "query": {"bool": {"filter": [case_name_filter(case_names)]}},
        },
    )
    seen_client_pairs: set[Tuple[str, str, str]] = set()
    for src in hits:
        canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
        if not canon:
            continue
        unmapped = src.get("unmapped") or {}
        role_name = str(
            src.get("role_description")
            or unmapped.get("role_name")
            or unmapped.get("role_description")
            or ""
        ).strip()
        if role_name:
            skey = role_name.lower()
            services[canon][skey] = {
                "name": role_name,
                "port": None,
                "protocol": None,
                "direction": "Inbound",
                "app_path": None,
                "source": "UAL",
                "category": classify_app_or_service(role_name),
            }
        src_ep = src.get("src_endpoint") or {}
        src_ip = str(src_ep.get("ip") or src.get("ip_address") or "").strip()
        src_host = str(src_ep.get("hostname") or src.get("dns_hostname") or "").strip()
        if src_ip or src_host:
            pair_key = (canon, src_ip or src_host.lower(), role_name.lower())
            if pair_key not in seen_client_pairs:
                seen_client_pairs.add(pair_key)
                clients[canon].append(
                    {
                        "src_ip": src_ip or None,
                        "src_host": src_host or None,
                        "role": role_name or "Server Access",
                        "count": int(src.get("count") or src.get("total_accesses") or 1),
                    }
                )
    return services, clients


def _query_risk_signals(
    case: Any,
    es: Any,
    case_names: Sequence[str],
    alias_map: Dict[str, str],
) -> Dict[str, Dict[str, Any]]:
    """Aggregate DetectionFindings (ES) + InvestigationLeads (Postgres) per canonical host."""
    risk: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {
            "detection_count": 0,
            "lead_count": 0,
            "max_severity": "none",
            "findings": [],
            "leads": [],
        }
    )
    sev_rank = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

    def _bump_sev(entry: Dict[str, Any], sev_str: str) -> None:
        s = sev_str.lower()
        if sev_rank.get(s, 0) > sev_rank.get(entry["max_severity"], 0):
            entry["max_severity"] = s

    # 1. ES detection findings
    if es is not None:
        hits = _safe_search(
            es,
            FINDINGS_INDEX_ALIAS,
            {
                "size": 500,
                "_source": ["system_name", "severity_id", "finding_info", "unmapped"],
                "query": {
                    "bool": {
                        "filter": [
                            case_name_filter(case_names),
                            {"term": {"type": "detection_finding"}},
                        ]
                    }
                },
            },
        )
        id_to_sev = {1: "low", 2: "low", 3: "medium", 4: "high", 5: "critical", 6: "critical"}
        for src in hits:
            canon = _match_system_alias(str(src.get("system_name") or ""), alias_map)
            if not canon:
                continue
            entry = risk[canon]
            entry["detection_count"] += 1
            sev_str = id_to_sev.get(int(src.get("severity_id") or 0), "medium")
            _bump_sev(entry, sev_str)
            title = (
                (src.get("finding_info") or {}).get("title")
                or (src.get("unmapped") or {}).get("rule_title")
                or "Detection finding"
            )
            if title not in entry["findings"] and len(entry["findings"]) < 5:
                entry["findings"].append(title)

    # 2. Postgres InvestigationLeads
    try:
        leads = (
            InvestigationLead.objects.filter(organization=case)
            .exclude(status=InvestigationLead.STATUS_DISMISSED)
            .only("id", "title", "severity_hint", "citations", "summary")
        )
        for lead in leads:
            matched_canons: set[str] = set()
            for cit in lead.citations or []:
                if isinstance(cit, dict):
                    sys_ref = str(cit.get("system_name") or cit.get("hostname") or "").strip()
                    canon = _match_system_alias(sys_ref, alias_map)
                    if canon:
                        matched_canons.add(canon)
            # Also match hostname mentions in lead title/summary
            if not matched_canons:
                blob = f"{lead.title} {lead.summary}".lower()
                for alias, canon in alias_map.items():
                    if len(alias) >= 4 and alias in blob:
                        matched_canons.add(canon)
            for canon in matched_canons:
                entry = risk[canon]
                entry["lead_count"] += 1
                if lead.severity_hint:
                    _bump_sev(entry, str(lead.severity_hint))
                if lead.title not in entry["leads"] and len(entry["leads"]) < 5:
                    entry["leads"].append(lead.title)
    except Exception:
        logger.debug("Network enrichment InvestigationLead query failed", exc_info=True)

    return risk


def enrich_organization_topology(
    case: Any,
    systems: Iterable[Any],
    es: Any = None,
) -> Dict[str, Any]:
    """Collect forensic services, applications, lateral connections, and risk signals."""
    alias_map: Dict[str, str] = {}
    for system in systems:
        canon = canonical_system_key(system)
        for alias in _system_es_aliases(system):
            alias_map[alias] = canon

    case_names = resolve_case_names_for_es(case)
    if es is None:
        try:
            es = get_es_client()
        except Exception:
            logger.debug("ES client unavailable during network topology enrichment", exc_info=True)
            es = None

    fw_services: Dict[str, Dict[str, Dict[str, Any]]] = {}
    rdp_listeners: Dict[str, Dict[str, Any]] = {}
    rdp_outbound: Dict[str, List[Dict[str, Any]]] = {}
    amcache_apps: Dict[str, Dict[str, Dict[str, Any]]] = {}
    srum_apps: Dict[str, Dict[str, Dict[str, Any]]] = {}
    ual_services: Dict[str, Dict[str, Dict[str, Any]]] = {}
    ual_clients: Dict[str, List[Dict[str, Any]]] = {}

    if es is not None and alias_map:
        fw_services = _query_firewall_services(es, case_names, alias_map)
        rdp_listeners, rdp_outbound = _query_rdp_artifacts(es, case_names, alias_map)
        amcache_apps = _query_amcache_apps(es, case_names, alias_map)
        srum_apps = _query_srum_apps(es, case_names, alias_map)
        ual_services, ual_clients = _query_ual_activity(es, case_names, alias_map)

    risk_by_canon = _query_risk_signals(case, es, case_names, alias_map)

    per_host: Dict[str, Dict[str, Any]] = {}
    all_canons = set(alias_map.values())
    for canon in all_canons:
        # Merge services
        svc_map: Dict[str, Dict[str, Any]] = {}
        svc_map.update(fw_services.get(canon, {}))
        if canon in rdp_listeners:
            svc_map["rdp|3389"] = rdp_listeners[canon]
        svc_map.update(ual_services.get(canon, {}))

        # Merge applications (Amcache + SRUM)
        app_map: Dict[str, Dict[str, Any]] = {}
        for k, app in amcache_apps.get(canon, {}).items():
            app_map[k] = dict(app)
        for k, sapp in srum_apps.get(canon, {}).items():
            # Match by executable name or normalized key
            base_k = k[:-4] if k.endswith(".exe") else k
            matched_k = next(
                (
                    ak
                    for ak in app_map
                    if ak == k
                    or ak == base_k
                    or (app_map[ak].get("path") or "").lower().endswith(f"\\{k}")
                ),
                None,
            )
            if matched_k:
                app_map[matched_k]["network_active"] = sapp["network_active"]
                app_map[matched_k]["bytes_sent"] += sapp["bytes_sent"]
                app_map[matched_k]["bytes_received"] += sapp["bytes_received"]
                if "SRUM" not in app_map[matched_k]["source"]:
                    app_map[matched_k]["source"] = f"{app_map[matched_k]['source']} + SRUM"
            else:
                app_map[k] = dict(sapp)

        # Sort high-signal categories first (RMM/Security/DB/Web before generic apps)
        cat_priority = {
            "rmm_remote": 0,
            "security_edr": 1,
            "database": 2,
            "web_server": 3,
            "identity_directory": 4,
            "admin_tool": 5,
            "browser": 6,
            "application": 7,
        }
        sorted_services = sorted(
            svc_map.values(),
            key=lambda s: (
                cat_priority.get(s.get("category", "application"), 9),
                s["name"].lower(),
            ),
        )[:MAX_PER_HOST_SERVICES]

        sorted_apps = sorted(
            app_map.values(),
            key=lambda a: (
                0 if a.get("network_active") else 1,
                cat_priority.get(a.get("category", "application"), 9),
                a["name"].lower(),
            ),
        )[:MAX_PER_HOST_APPS]

        sources_used: List[str] = ["Registry"]
        if fw_services.get(canon):
            sources_used.append("Firewall")
        if canon in rdp_listeners or rdp_outbound.get(canon):
            sources_used.append("RDP")
        if amcache_apps.get(canon):
            sources_used.append("Amcache")
        if srum_apps.get(canon):
            sources_used.append("SRUM")
        if ual_services.get(canon) or ual_clients.get(canon):
            sources_used.append("UAL")

        per_host[canon] = {
            "services": sorted_services,
            "applications": sorted_apps,
            "service_count": len(svc_map),
            "application_count": len(app_map),
            "rdp_outbound": rdp_outbound.get(canon, []),
            "ual_clients": ual_clients.get(canon, []),
            "risk": risk_by_canon.get(
                canon,
                {
                    "detection_count": 0,
                    "lead_count": 0,
                    "max_severity": "none",
                    "findings": [],
                    "leads": [],
                },
            ),
            "artifact_sources": list(dict.fromkeys(sources_used)),
        }

    return per_host


def build_shared_service_and_app_graph(
    system_nodes: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Build toggleable Service & Application overlay nodes and host->service/app edges.

    Prioritizes services and applications that are shared across hosts, network-active,
    or belong to high-signal IR categories (RMM, security/EDR, database, web server).
    """
    extra_nodes: List[Dict[str, Any]] = []
    extra_edges: List[Dict[str, Any]] = []

    service_hosts: Dict[str, Dict[str, Any]] = {}
    app_hosts: Dict[str, Dict[str, Any]] = {}

    for node in system_nodes:
        node_id = node["id"]
        data = node.get("data") or {}
        primary_sys_id = data.get("primary_system_id") or (data.get("system_ids") or [None])[0]
        for svc in data.get("services") or []:
            key = f"{svc['name'].lower()}|{str(svc.get('port') or '').lower()}"
            bucket = service_hosts.setdefault(
                key,
                {
                    "name": svc["name"],
                    "port": svc.get("port"),
                    "protocol": svc.get("protocol"),
                    "category": svc.get("category", "application"),
                    "source": svc.get("source", "Firewall"),
                    "hosts": [],
                },
            )
            if node_id not in [h[0] for h in bucket["hosts"]]:
                bucket["hosts"].append((node_id, data.get("hostname") or node_id, primary_sys_id))

        for app in data.get("applications") or []:
            key = app["name"].lower()
            bucket = app_hosts.setdefault(
                key,
                {
                    "name": app["name"],
                    "vendor": app.get("vendor"),
                    "category": app.get("category", "application"),
                    "source": app.get("source", "Amcache"),
                    "network_active": bool(app.get("network_active")),
                    "hosts": [],
                },
            )
            if app.get("network_active"):
                bucket["network_active"] = True
            if node_id not in [h[0] for h in bucket["hosts"]]:
                bucket["hosts"].append((node_id, data.get("hostname") or node_id, primary_sys_id))

    high_signal_cats = {
        "rmm_remote",
        "database",
        "web_server",
        "identity_directory",
        "security_edr",
    }

    ranked_services = sorted(
        service_hosts.values(),
        key=lambda s: (
            0 if s["category"] in high_signal_cats else 1,
            -len(s["hosts"]),
            s["name"].lower(),
        ),
    )[:MAX_SHARED_SERVICE_NODES]

    for idx, svc in enumerate(ranked_services, start=1):
        svc_id = f"service-{idx}"
        label = f"{svc['name']} (:{svc['port']})" if svc.get("port") else svc["name"]
        extra_nodes.append(
            {
                "id": svc_id,
                "type": "service",
                "label": label,
                "position": {"x": 0, "y": 0},
                "data": {
                    "hostname": label,
                    "service_name": svc["name"],
                    "port": svc.get("port"),
                    "protocol": svc.get("protocol"),
                    "category": svc["category"],
                    "artifact_sources": [svc["source"]],
                    "ip_addresses": [],
                    "is_evidence": False,
                    "confidence": "high",
                    "node_type": "service",
                    "entity_type": "service",
                    "roles": ["service"],
                    "discovery_count": len(svc["hosts"]),
                    "source_system_details": [
                        {"id": sys_id, "node_id": hid, "name": hname}
                        for hid, hname, sys_id in svc["hosts"]
                    ],
                },
            }
        )
        for hid, _, _ in svc["hosts"]:
            extra_edges.append(
                {
                    "id": f"svc-edge-{hid}-{svc_id}",
                    "source": hid,
                    "target": svc_id,
                    "type": "runs_service",
                    "label": f":{svc['port']}" if svc.get("port") else "Runs Service",
                }
            )

    notable_apps = [
        a
        for a in app_hosts.values()
        if len(a["hosts"]) > 1 or a["network_active"] or a["category"] in high_signal_cats
    ]
    if not notable_apps:
        notable_apps = list(app_hosts.values())
    ranked_apps = sorted(
        notable_apps,
        key=lambda a: (
            0 if a["category"] == "rmm_remote" else 1,
            0 if a["network_active"] else 1,
            -len(a["hosts"]),
            a["name"].lower(),
        ),
    )[:MAX_SHARED_APP_NODES]

    for idx, app in enumerate(ranked_apps, start=1):
        app_id = f"app-{idx}"
        extra_nodes.append(
            {
                "id": app_id,
                "type": "application",
                "label": app["name"],
                "position": {"x": 0, "y": 0},
                "data": {
                    "hostname": app["name"],
                    "vendor": app.get("vendor"),
                    "category": app["category"],
                    "network_active": app["network_active"],
                    "artifact_sources": [app["source"]],
                    "ip_addresses": [],
                    "is_evidence": False,
                    "confidence": "high",
                    "node_type": "application",
                    "entity_type": "application",
                    "roles": ["application"],
                    "discovery_count": len(app["hosts"]),
                    "source_system_details": [
                        {"id": sys_id, "node_id": hid, "name": hname}
                        for hid, hname, sys_id in app["hosts"]
                    ],
                },
            }
        )
        for hid, _, _ in app["hosts"]:
            extra_edges.append(
                {
                    "id": f"app-edge-{hid}-{app_id}",
                    "source": hid,
                    "target": app_id,
                    "type": "has_application",
                    "label": "Network App" if app["network_active"] else "Installed",
                }
            )

    return extra_nodes, extra_edges
