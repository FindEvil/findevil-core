#!/usr/bin/env python3
"""
Network Diagram API Views

Provides API endpoints for enterprise network topology and forensic discovery
diagram visualization.
"""

import logging
from collections import defaultdict
from typing import Any, Dict, List

from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .models import Organization, System
from .network_entity_discovery import NetworkEntityDiscovery
from .network_topology_enrichment import (
    build_shared_service_and_app_graph,
    canonical_system_display_name,
    canonical_system_key,
    enrich_organization_topology,
    extract_host_interfaces,
    extract_public_ips,
    infer_system_node_type,
    is_public_ip,
    sanitize_forensic_timestamp,
)
from .tenant_permissions import check_org_access, check_system_access

logger = logging.getLogger(__name__)


@api_view(["GET"])
def organization_network_diagram(request, organization_id):
    """
    Get network diagram data for an organization.

    Returns canonical host nodes, discovered infrastructure entities, optional
    shared service/application overlay nodes, and typed topology edges.
    """
    if denied := check_org_access(request, organization_id, "organization_network_diagram"):
        return denied
    try:
        case = get_object_or_404(Organization, id=organization_id)
        deduplicate = (request.GET.get("dedup") or "true").strip().lower() != "false"

        systems = list(case.systems.all().order_by("-created_at", "-id"))
        extracted_systems = [s for s in systems if s.system_info_extracted]
        system_by_id = {s.id: s for s in systems}

        # Discover and aggregate network entities
        discovery = NetworkEntityDiscovery()
        aggregated_entities = discovery.aggregate_case_entities(case)

        def _compute_system_roles(system, entities):
            base = infer_system_node_type(system)
            roles = [base] if base else ["workstation"]
            if system.is_domain_controller and "domain_controller" not in roles:
                roles.append("domain_controller")
            for entity in entities:
                if not _system_matches_entity(system, entity):
                    continue
                et = entity.get("type")
                if et and et not in roles:
                    roles.append(et)
            return roles

        entities_to_add = [
            e
            for e in aggregated_entities
            if not any(_system_matches_entity(s, e) for s in extracted_systems)
        ]
        entity_id_map = {id(e): i + 1 for i, e in enumerate(entities_to_add)}

        def _entity_node_id(entity):
            return f"entity-{entity_id_map.get(id(entity), 0)}"

        # Enrich with parsed forensic services, apps, lateral edges, and risk signals
        enrichment_by_canon = enrich_organization_topology(case, extracted_systems)

        # Group extracted systems by canonical key when deduplicating acquisitions
        grouped_systems: Dict[str, List[System]] = defaultdict(list)
        for system in extracted_systems:
            key = canonical_system_key(system) if deduplicate else f"system-{system.id}"
            grouped_systems[key].append(system)

        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        def _add_edge(edge_id: str, source: str, target: str, edge_type: str, label: str) -> None:
            if not source or not target or source == target:
                return
            sig = (source, target, edge_type)
            if sig in seen_edges:
                return
            seen_edges.add(sig)
            edges.append(
                {
                    "id": edge_id,
                    "source": source,
                    "target": target,
                    "type": edge_type,
                    "label": label,
                }
            )

        system_nodes: List[Dict[str, Any]] = []
        # Lookup indexes for matching lateral RDP / UAL targets back to nodes
        host_lookup: Dict[str, str] = {}
        ip_lookup: Dict[str, str] = {}

        for canon_key, group in grouped_systems.items():
            # Prefer system with most info / newest creation
            primary = max(
                group,
                key=lambda s: (
                    1 if s.is_domain_controller else 0,
                    len(_get_all_system_ips(s)),
                    1 if s.os_display_name else 0,
                    s.id,
                ),
            )
            display_name = canonical_system_display_name(primary)
            all_ips = sorted({ip for s in group for ip in _get_all_system_ips(s)})
            merged_roles: List[str] = []
            for s in group:
                for role in _compute_system_roles(s, aggregated_entities):
                    if role not in merged_roles:
                        merged_roles.append(role)

            node_type = infer_system_node_type(primary, merged_roles)
            os_display = next((s.os_display_name for s in group if s.os_display_name), "") or (
                primary.os or ""
            )
            domain = next((s.domain for s in group if s.domain), "")
            is_dc = (
                any(s.is_domain_controller for s in group) or "domain_controller" in merged_roles
            )
            canon_enrichment = enrichment_by_canon.get(canonical_system_key(primary), {})
            public_ips = extract_public_ips(all_ips)
            host_interfaces = extract_host_interfaces(group)

            node_id = f"system-{primary.id}"
            acquisitions = [
                {
                    "id": s.id,
                    "name": s.name,
                    "hostname": s.hostname or s.name,
                    "created_at": s.created_at.isoformat() if s.created_at else None,
                }
                for s in group
            ]

            node = {
                "id": node_id,
                "type": node_type,
                "label": display_name,
                "position": {"x": 0, "y": 0},
                "data": {
                    "hostname": display_name,
                    "primary_system_id": primary.id,
                    "system_ids": [s.id for s in group],
                    "acquisition_count": len(group),
                    "acquisitions": acquisitions,
                    "ip_addresses": all_ips or (primary.ip_addresses or []),
                    "all_ip_addresses": all_ips,
                    "public_ips": public_ips,
                    "interfaces": host_interfaces,
                    "os_display_name": os_display,
                    "domain": domain,
                    "is_evidence": True,
                    "confidence": "high",
                    "system_type": node_type,
                    "is_domain_controller": is_dc,
                    "node_type": "system",
                    "roles": merged_roles or [node_type],
                    "services": canon_enrichment.get("services", []),
                    "applications": canon_enrichment.get("applications", []),
                    "service_count": canon_enrichment.get("service_count", 0),
                    "application_count": canon_enrichment.get("application_count", 0),
                    "risk": canon_enrichment.get(
                        "risk",
                        {
                            "detection_count": 0,
                            "lead_count": 0,
                            "max_severity": "none",
                            "findings": [],
                            "leads": [],
                        },
                    ),
                    "artifact_sources": canon_enrichment.get("artifact_sources", ["Registry"]),
                },
            }
            nodes.append(node)
            system_nodes.append(node)

            host_lookup[display_name.lower()] = node_id
            for s in group:
                if s.hostname:
                    host_lookup[s.hostname.strip().lower()] = node_id
                if s.name:
                    host_lookup[s.name.strip().lower()] = node_id
            for ip in all_ips:
                ip_lookup[ip] = node_id

        # Add discovered network entity nodes (not merged into an evidence system)
        for entity in entities_to_add:
            eid = entity_id_map[id(entity)]
            source_ids = [sid for sid in (entity.get("source_systems") or []) if sid]
            source_details = []
            seen_src_names = set()
            for sid in source_ids:
                src_sys = system_by_id.get(sid)
                src_name = canonical_system_display_name(src_sys) if src_sys else f"System #{sid}"
                if (sid, src_name) not in seen_src_names:
                    seen_src_names.add((sid, src_name))
                    source_details.append({"id": sid, "name": src_name})

            entity_ips = entity.get("ip_addresses", [])
            entity_public_ips = extract_public_ips(entity_ips)
            is_external_entity = bool(entity_public_ips) or (
                bool(entity.get("hostname")) and is_public_ip(str(entity.get("hostname")))
            )
            data: Dict[str, Any] = {
                "hostname": entity["hostname"],
                "ip_addresses": entity_ips,
                "public_ips": entity_public_ips,
                "is_external": is_external_entity,
                "entity_type": entity["type"],
                "confidence": entity.get("confidence", "medium"),
                "discovery_count": entity.get("discovery_count", 1),
                "source_systems": source_ids,
                "source_system_details": source_details,
                "is_evidence": False,
                "node_type": "entity",
                "roles": [entity["type"]],
                "artifact_sources": [str(entity.get("source") or "registry").title()],
            }
            if entity["type"] == "network":
                data["subnet_info"] = entity.get("subnet_info")
                data["gateway_ips"] = entity.get("gateway_ips", [])
            if entity["type"] == "vpn_network":
                data["profile_guid"] = entity.get("profile_guid", "")
                data["category"] = entity.get("category", 0)
                data["date_last_connected"] = sanitize_forensic_timestamp(
                    entity.get("date_last_connected")
                )

            entity_node_id = f"entity-{eid}"
            nodes.append(
                {
                    "id": entity_node_id,
                    "type": _get_entity_node_type(entity["type"]),
                    "label": entity["hostname"],
                    "position": {"x": 0, "y": 0},
                    "data": data,
                }
            )
            if entity.get("hostname"):
                host_lookup.setdefault(entity["hostname"].strip().lower(), entity_node_id)
            for ip in entity.get("ip_addresses") or []:
                ip_lookup.setdefault(ip, entity_node_id)

        # Build topology edges between canonical system nodes and entities / DCs
        dc_system_node_ids = {
            n["id"]
            for n in system_nodes
            if n["type"] == "domain_controller" or n["data"].get("is_domain_controller")
        }

        for canon_key, group in grouped_systems.items():
            primary = next(
                (n for n in system_nodes if group[0].id in n["data"]["system_ids"]),
                None,
            )
            if not primary:
                continue
            system_node_id = primary["id"]
            system_domain = (primary["data"].get("domain") or "").strip()

            # 1. Domain membership edges (host -> DC entity or DC system)
            if system_domain:
                for entity in entities_to_add:
                    if (
                        entity["type"] == "domain_controller"
                        and (entity.get("domain") or "").strip().lower() == system_domain.lower()
                    ):
                        _add_edge(
                            f"domain-{system_node_id}-{_entity_node_id(entity)}",
                            system_node_id,
                            _entity_node_id(entity),
                            "domain_member",
                            "Domain Member",
                        )
                if system_node_id not in dc_system_node_ids:
                    for dc_node in system_nodes:
                        if dc_node["id"] not in dc_system_node_ids:
                            continue
                        dc_domain = (dc_node["data"].get("domain") or "").strip()
                        if dc_domain and dc_domain.lower() != system_domain.lower():
                            continue
                        _add_edge(
                            f"domain-sys-{system_node_id}-{dc_node['id']}",
                            system_node_id,
                            dc_node["id"],
                            "domain_member",
                            "Domain Member",
                        )

            # 2. Interface-based edges across all acquisitions in the canonical group
            for system in group:
                for interface in system.network_interfaces or []:
                    for dns_server in interface.get("dns_servers", []) or []:
                        dns_val = str(dns_server or "").strip()
                        if not dns_val:
                            continue
                        for entity in entities_to_add:
                            if entity["type"] != "dns_server":
                                continue
                            ips = entity.get("ip_addresses", []) or []
                            host = (entity.get("hostname") or "").strip()
                            if dns_val in ips or dns_val == host:
                                eid = _entity_node_id(entity)
                                _add_edge(
                                    f"dns-{system_node_id}-{eid}",
                                    system_node_id,
                                    eid,
                                    "dns_client",
                                    "DNS",
                                )
                                break

                    ip_addresses = interface.get("ip_addresses", [])
                    subnet_masks = interface.get("subnet_masks", [])
                    gateways = [
                        str(g).strip()
                        for g in (interface.get("default_gateways") or [])
                        if g and str(g).strip()
                    ]
                    for entity in entities_to_add:
                        if entity["type"] != "network":
                            continue
                        eid = _entity_node_id(entity)
                        subnet_info = entity.get("subnet_info") or {}
                        gateway_ips = entity.get("gateway_ips", [])
                        hostname = entity.get("hostname", "")
                        connected = any(gw in gateway_ips or gw == hostname for gw in gateways)
                        if not connected:
                            connected = any(
                                i < len(subnet_masks) and _ip_in_subnet(ip, subnet_info)
                                for i, ip in enumerate(ip_addresses)
                            )
                        if connected:
                            _add_edge(
                                f"network-{system_node_id}-{eid}",
                                system_node_id,
                                eid,
                                "network_member",
                                "Subnet",
                            )

                    dhcp_server = (interface.get("dhcp_server") or "").strip()
                    if dhcp_server:
                        for entity in entities_to_add:
                            if entity["type"] != "dhcp_server":
                                continue
                            ips = entity.get("ip_addresses", []) or []
                            host = (entity.get("hostname") or "").strip()
                            if dhcp_server in ips or dhcp_server in host:
                                eid = _entity_node_id(entity)
                                _add_edge(
                                    f"dhcp-{system_node_id}-{eid}",
                                    system_node_id,
                                    eid,
                                    "dhcp_client",
                                    "DHCP",
                                )
                                break

                for profile in system.network_profiles or []:
                    if profile.get("inferred_type") != "vpn":
                        continue
                    profile_name = (profile.get("profile_name") or "").strip()
                    profile_guid = profile.get("profile_guid", "")
                    for entity in entities_to_add:
                        if entity["type"] != "vpn_network":
                            continue
                        entity_host = (entity.get("hostname") or "").strip()
                        entity_guid = entity.get("profile_guid", "")
                        if profile_name == entity_host or (
                            profile_guid and profile_guid == entity_guid
                        ):
                            eid = _entity_node_id(entity)
                            _add_edge(
                                f"vpn-{system_node_id}-{eid}",
                                system_node_id,
                                eid,
                                "vpn_client",
                                "VPN",
                            )
                            break

            # 3. Lateral RDP / UAL edges from parsed forensic artifacts
            canon_enrichment = enrichment_by_canon.get(canonical_system_key(group[0]), {})
            for rdp in canon_enrichment.get("rdp_outbound") or []:
                target_raw = (rdp.get("target_host") or "").strip()
                target_id = ip_lookup.get(target_raw) or host_lookup.get(target_raw.lower())
                if target_id:
                    _add_edge(
                        f"rdp-{system_node_id}-{target_id}",
                        system_node_id,
                        target_id,
                        "rdp_session",
                        "RDP",
                    )

            for ual in canon_enrichment.get("ual_clients") or []:
                src_ip = (ual.get("src_ip") or "").strip()
                src_host = (ual.get("src_host") or "").strip().lower()
                src_id = ip_lookup.get(src_ip) or host_lookup.get(src_host)
                if src_id:
                    _add_edge(
                        f"ual-{src_id}-{system_node_id}",
                        src_id,
                        system_node_id,
                        "ual_access",
                        ual.get("role") or "UAL Access",
                    )

        # 4. Emit Internet / WAN gateway node + Public WAN edges when public IPs or external infra exist
        public_hosts = [n for n in system_nodes if n["data"].get("public_ips")]
        external_entities = [
            n
            for n in nodes
            if n["data"].get("node_type") == "entity" and n["data"].get("is_external")
        ]
        if public_hosts or external_entities:
            internet_id = "entity-internet"
            all_public_ips = sorted(
                {ip for n in public_hosts for ip in (n["data"].get("public_ips") or [])}
                | {ip for n in external_entities for ip in (n["data"].get("public_ips") or [])}
            )
            nodes.append(
                {
                    "id": internet_id,
                    "type": "internet",
                    "label": "Internet / WAN",
                    "position": {"x": 0, "y": 0},
                    "data": {
                        "hostname": "Internet / WAN",
                        "ip_addresses": all_public_ips,
                        "public_ips": all_public_ips,
                        "is_external": True,
                        "entity_type": "internet",
                        "confidence": "high",
                        "discovery_count": len(public_hosts) + len(external_entities),
                        "is_evidence": False,
                        "node_type": "entity",
                        "roles": ["internet"],
                        "artifact_sources": ["Registry", "TCPIP"],
                    },
                }
            )
            for hn in public_hosts:
                pub_label = ", ".join((hn["data"].get("public_ips") or [])[:1]) or "Public WAN"
                _add_edge(
                    f"wan-{hn['id']}-{internet_id}",
                    hn["id"],
                    internet_id,
                    "wan_uplink",
                    pub_label,
                )
            for en in external_entities:
                _add_edge(
                    f"wan-{en['id']}-{internet_id}",
                    en["id"],
                    internet_id,
                    "wan_uplink",
                    "External",
                )

        # 5. Append toggleable Service & Application overlay nodes + edges
        overlay_nodes, overlay_edges = build_shared_service_and_app_graph(system_nodes)
        nodes.extend(overlay_nodes)
        for edge in overlay_edges:
            _add_edge(
                edge["id"],
                edge["source"],
                edge["target"],
                edge["type"],
                edge["label"],
            )

        service_nodes_count = sum(1 for n in overlay_nodes if n["type"] == "service")
        app_nodes_count = sum(1 for n in overlay_nodes if n["type"] == "application")
        total_detections = sum(
            int((n["data"].get("risk") or {}).get("detection_count") or 0) for n in system_nodes
        )
        total_leads = sum(
            int((n["data"].get("risk") or {}).get("lead_count") or 0) for n in system_nodes
        )
        public_ip_hosts = sum(1 for n in system_nodes if n["data"].get("public_ips"))

        return Response(
            {
                "nodes": nodes,
                "edges": edges,
                "metadata": {
                    "organization_id": case.id,
                    "organization_name": case.name,
                    "case_name": case.name,
                    "total_systems": len(system_nodes),
                    "raw_systems": len(systems),
                    "extracted_systems": len(extracted_systems),
                    "total_entities": len(entities_to_add),
                    "merged_count": len(aggregated_entities) - len(entities_to_add),
                    "edge_count": len(edges),
                    "service_count": service_nodes_count,
                    "application_count": app_nodes_count,
                    "detection_count": total_detections,
                    "lead_count": total_leads,
                    "public_ip_hosts": public_ip_hosts,
                    "deduplicated": deduplicate,
                    "view_type": "organization",
                },
            }
        )

    except Exception as e:
        logger.error(f"Error generating case network diagram: {e}")
        return Response(
            {"error": "Failed to generate network diagram"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["GET"])
def system_network_diagram(request, system_id):
    """
    Get network diagram data for a specific system.

    Returns nodes and edges showing the system and its network connections.
    """
    if denied := check_system_access(request, system_id, "system_network_diagram"):
        return denied
    try:
        system = get_object_or_404(System, id=system_id)

        if not system.system_info_extracted:
            return Response(
                {
                    "nodes": [],
                    "edges": [],
                    "metadata": {
                        "system_id": system.id,
                        "system_name": system.name,
                        "view_type": "system",
                        "message": "System information not yet extracted",
                    },
                }
            )

        case = system.organization
        discovery = NetworkEntityDiscovery()
        aggregated_entities = discovery.aggregate_case_entities(case)
        enrichment_by_canon = enrich_organization_topology(case, [system])
        canon_enrichment = enrichment_by_canon.get(canonical_system_key(system), {})

        connected_entities = []
        for entity in aggregated_entities:
            if _system_matches_entity(system, entity):
                continue
            is_connected = False
            if entity["type"] == "domain_controller" and entity.get("domain") == system.domain:
                is_connected = True
            for interface in system.network_interfaces or []:
                for dns in interface.get("dns_servers", []) or []:
                    if not dns:
                        continue
                    dns_val = str(dns).strip()
                    if entity["type"] == "dns_server":
                        ips = entity.get("ip_addresses", []) or []
                        host = (entity.get("hostname") or "").strip()
                        if dns_val in ips or dns_val == host:
                            is_connected = True
            for interface in system.network_interfaces or []:
                gateways = [
                    str(g).strip()
                    for g in (interface.get("default_gateways") or [])
                    if g and str(g).strip()
                ]
                ip_addresses = interface.get("ip_addresses", [])
                subnet_masks = interface.get("subnet_masks", [])
                if entity["type"] == "network":
                    subnet_info = entity.get("subnet_info") or {}
                    gateway_ips = entity.get("gateway_ips", [])
                    hostname = entity.get("hostname", "")
                    for gw in gateways:
                        if gw in gateway_ips or gw == hostname:
                            is_connected = True
                            break
                    if not is_connected:
                        for i, ip in enumerate(ip_addresses):
                            if i < len(subnet_masks) and _ip_in_subnet(ip, subnet_info):
                                is_connected = True
                                break
            if not is_connected and entity["type"] == "vpn_network":
                for profile in system.network_profiles or []:
                    if profile.get("inferred_type") != "vpn":
                        continue
                    profile_name = (profile.get("profile_name") or "").strip()
                    profile_guid = profile.get("profile_guid", "")
                    entity_host = (entity.get("hostname") or "").strip()
                    entity_guid = entity.get("profile_guid", "")
                    if profile_name == entity_host or profile_guid == entity_guid:
                        is_connected = True
                        break
            if is_connected:
                connected_entities.append(entity)

        nodes = []
        edges = []

        all_ips = sorted(_get_all_system_ips(system))
        roles = [infer_system_node_type(system)]
        if system.is_domain_controller and "domain_controller" not in roles:
            roles.append("domain_controller")
        for entity in aggregated_entities:
            if _system_matches_entity(system, entity) and entity.get("type") not in roles:
                roles.append(entity["type"])

        node_type = infer_system_node_type(system, roles)
        display_name = canonical_system_display_name(system)
        system_node = {
            "id": f"system-{system.id}",
            "type": node_type,
            "label": display_name,
            "position": {"x": 0, "y": 0},
            "data": {
                "hostname": display_name,
                "primary_system_id": system.id,
                "system_ids": [system.id],
                "acquisition_count": 1,
                "ip_addresses": list(all_ips) or (system.ip_addresses or []),
                "all_ip_addresses": list(all_ips),
                "public_ips": extract_public_ips(all_ips),
                "interfaces": extract_host_interfaces([system]),
                "os_display_name": system.os_display_name or "",
                "domain": system.domain or "",
                "is_evidence": True,
                "confidence": "high",
                "system_type": node_type,
                "is_domain_controller": system.is_domain_controller,
                "node_type": "system",
                "roles": roles,
                "services": canon_enrichment.get("services", []),
                "applications": canon_enrichment.get("applications", []),
                "service_count": canon_enrichment.get("service_count", 0),
                "application_count": canon_enrichment.get("application_count", 0),
                "risk": canon_enrichment.get(
                    "risk",
                    {
                        "detection_count": 0,
                        "lead_count": 0,
                        "max_severity": "none",
                        "findings": [],
                        "leads": [],
                    },
                ),
                "artifact_sources": canon_enrichment.get("artifact_sources", ["Registry"]),
            },
        }
        nodes.append(system_node)

        for idx, entity in enumerate(connected_entities, start=1):
            data = {
                "hostname": entity["hostname"],
                "ip_addresses": entity.get("ip_addresses", []),
                "entity_type": entity["type"],
                "confidence": entity.get("confidence", "medium"),
                "discovery_count": entity.get("discovery_count", 1),
                "source_systems": entity.get("source_systems", []),
                "is_evidence": False,
                "node_type": "entity",
                "roles": [entity["type"]],
                "artifact_sources": [str(entity.get("source") or "registry").title()],
            }
            if entity["type"] == "network":
                data["subnet_info"] = entity.get("subnet_info")
                data["gateway_ips"] = entity.get("gateway_ips", [])
            if entity["type"] == "vpn_network":
                data["profile_guid"] = entity.get("profile_guid", "")
                data["category"] = entity.get("category", 0)
                data["date_last_connected"] = sanitize_forensic_timestamp(
                    entity.get("date_last_connected")
                )
            nodes.append(
                {
                    "id": f"entity-{idx}",
                    "type": _get_entity_node_type(entity["type"]),
                    "label": entity["hostname"],
                    "position": {"x": 0, "y": 0},
                    "data": data,
                }
            )

        system_node_id = f"system-{system.id}"
        seen_edges: set[tuple[str, str, str]] = set()

        def _add_sys_edge(edge_id: str, target: str, edge_type: str, label: str) -> None:
            sig = (system_node_id, target, edge_type)
            if sig in seen_edges:
                return
            seen_edges.add(sig)
            edges.append(
                {
                    "id": edge_id,
                    "source": system_node_id,
                    "target": target,
                    "type": edge_type,
                    "label": label,
                }
            )

        if system.domain:
            for idx, entity in enumerate(connected_entities, start=1):
                if entity["type"] == "domain_controller" and entity.get("domain") == system.domain:
                    _add_sys_edge(
                        f"domain-{system.id}-entity-{idx}",
                        f"entity-{idx}",
                        "domain_member",
                        "Domain Member",
                    )

        for interface in system.network_interfaces or []:
            for dns_server in interface.get("dns_servers", []) or []:
                for idx, entity in enumerate(connected_entities, start=1):
                    if entity["type"] == "dns_server" and dns_server in entity.get(
                        "ip_addresses", []
                    ) + [entity["hostname"]]:
                        _add_sys_edge(
                            f"dns-{system.id}-entity-{idx}",
                            f"entity-{idx}",
                            "dns_client",
                            "DNS",
                        )

            gateways = [
                str(g).strip()
                for g in (interface.get("default_gateways") or [])
                if g and str(g).strip()
            ]
            ip_addresses = interface.get("ip_addresses", [])
            subnet_masks = interface.get("subnet_masks", [])
            for idx, entity in enumerate(connected_entities, start=1):
                if entity["type"] != "network":
                    continue
                subnet_info = entity.get("subnet_info") or {}
                gateway_ips = entity.get("gateway_ips", [])
                hostname = entity.get("hostname", "")
                connected = any(gw in gateway_ips or gw == hostname for gw in gateways)
                if not connected:
                    connected = any(
                        i < len(subnet_masks) and _ip_in_subnet(ip, subnet_info)
                        for i, ip in enumerate(ip_addresses)
                    )
                if connected:
                    _add_sys_edge(
                        f"network-{system.id}-entity-{idx}",
                        f"entity-{idx}",
                        "network_member",
                        "Subnet",
                    )

        for profile in system.network_profiles or []:
            if profile.get("inferred_type") != "vpn":
                continue
            profile_name = (profile.get("profile_name") or "").strip()
            profile_guid = profile.get("profile_guid", "")
            for idx, entity in enumerate(connected_entities, start=1):
                if entity["type"] != "vpn_network":
                    continue
                entity_host = (entity.get("hostname") or "").strip()
                entity_guid = entity.get("profile_guid", "")
                if profile_name == entity_host or (profile_guid and profile_guid == entity_guid):
                    _add_sys_edge(
                        f"vpn-{system.id}-entity-{idx}",
                        f"entity-{idx}",
                        "vpn_client",
                        "VPN",
                    )
                    break

        overlay_nodes, overlay_edges = build_shared_service_and_app_graph([system_node])
        nodes.extend(overlay_nodes)
        edges.extend(overlay_edges)

        return Response(
            {
                "nodes": nodes,
                "edges": edges,
                "metadata": {
                    "organization_id": case.id,
                    "organization_name": case.name,
                    "system_id": system.id,
                    "system_name": display_name,
                    "total_entities": len(connected_entities),
                    "edge_count": len(edges),
                    "view_type": "system",
                },
            }
        )

    except Exception as e:
        logger.error(f"Error generating system network diagram: {e}")
        return Response(
            {"error": "Failed to generate network diagram"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


@api_view(["POST"])
def refresh_network_entities(request, organization_id):
    """
    Re-discover network entities for all systems in a case.
    """
    if denied := check_org_access(request, organization_id, "refresh_network_entities"):
        return denied
    try:
        case = get_object_or_404(Organization, id=organization_id)

        discovery = NetworkEntityDiscovery()
        updated_count = 0

        for system in case.systems.all():
            if system.system_info_extracted:
                discovery.update_system_network_entities(system)
                updated_count += 1

        return Response(
            {
                "message": f"Refreshed network entities for {updated_count} systems",
                "updated_systems": updated_count,
            }
        )

    except Exception as e:
        logger.error(f"Error refreshing network entities: {e}")
        return Response(
            {"error": "Failed to refresh network entities"},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )


def _get_system_node_type(system):
    """Get React Flow node type for a system."""
    return infer_system_node_type(system)


def _get_entity_node_type(entity_type):
    """Get React Flow node type for a network entity."""
    type_mapping = {
        "domain_controller": "domain_controller",
        "dns_server": "dns_server",
        "dhcp_server": "dhcp_server",
        "network": "network",
        "vpn_network": "vpn_network",
    }
    return type_mapping.get(entity_type, "infrastructure")


def _get_all_system_ips(system) -> set:
    """
    Collect ALL IP addresses for a system from every source.
    Used for merging entities that represent the same machine.
    """
    ips = set()
    for ip in system.ip_addresses or []:
        if ip and str(ip).strip():
            ips.add(str(ip).strip())
    for iface in system.network_interfaces or []:
        for ip in (iface.get("ip_addresses") or []) + (iface.get("dhcp_ip_addresses") or []):
            if ip and str(ip).strip():
                ips.add(str(ip).strip())
    try:
        import ipaddress

        normalized = set()
        for ip in ips:
            try:
                addr = ipaddress.IPv4Address(ip)
                normalized.add(str(addr))
            except ipaddress.AddressValueError:
                normalized.add(ip)
        return normalized
    except Exception:
        return ips


def _get_entity_ips_and_hostname(entity) -> tuple:
    """Get normalized IPs and hostname from an entity for matching."""
    ips = set()
    for ip in entity.get("ip_addresses") or []:
        if ip and str(ip).strip():
            ips.add(str(ip).strip())
    try:
        import ipaddress

        normalized = set()
        for ip in ips:
            try:
                addr = ipaddress.IPv4Address(ip)
                normalized.add(str(addr))
            except ipaddress.AddressValueError:
                normalized.add(ip)
        ips = normalized
    except Exception:
        pass
    hostname = (entity.get("hostname") or "").strip()
    return ips, hostname


def _system_matches_entity(system, entity) -> bool:
    """
    Check if a system and entity represent the same machine.
    Match by: IP overlap, or hostname match (case-insensitive).
    """
    sys_ips = _get_all_system_ips(system)
    sys_host = (system.hostname or system.name or "").strip().lower()
    sys_canon = canonical_system_display_name(system).lower()
    entity_ips, entity_host = _get_entity_ips_and_hostname(entity)
    entity_host_lower = entity_host.lower() if entity_host else ""
    if sys_ips & entity_ips:
        return True
    if entity_host_lower and entity_host_lower in (sys_host, sys_canon):
        return True
    if entity_host and entity_host in sys_ips:
        return True
    if entity_host_lower and any(
        entity_host_lower in ip or ip in entity_host_lower for ip in sys_ips
    ):
        return True
    return False


def _ip_in_subnet(ip_address: str, subnet_info: Dict[str, Any]) -> bool:
    """Check if an IP address belongs to a subnet."""
    try:
        import ipaddress

        network_cidr = subnet_info.get("cidr", "")
        if not network_cidr:
            return False

        network = ipaddress.IPv4Network(network_cidr, strict=False)
        ip = ipaddress.IPv4Address(ip_address)

        return ip in network
    except Exception:
        return False
