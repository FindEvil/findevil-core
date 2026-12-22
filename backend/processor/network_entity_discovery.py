#!/usr/bin/env python3
"""
Network Entity Discovery Service

Discovers network entities (domain controllers, DNS servers, gateways, DHCP servers)
from forensic data extracted from systems. Aggregates and deduplicates entities
across multiple systems to build a comprehensive network topology.
"""

import logging
from collections import defaultdict
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class NetworkEntityDiscovery:
    """
    Service for discovering network entities from forensic data.
    """

    def __init__(self):
        self.entity_types = {
            "domain_controller": "Domain Controller",
            "dns_server": "DNS Server",
            "dhcp_server": "DHCP Server",
            "network": "Network",
            "vpn_network": "VPN Network",
        }

    def discover_from_system(self, system) -> List[Dict[str, Any]]:
        """
        Extract network entities from a single system's forensic data.

        Args:
            system: System model instance with extracted forensic data

        Returns:
            List of discovered network entities
        """
        entities = []

        try:
            # Extract domain controllers from domain_info
            dc_entities = self._extract_domain_controllers(system.domain_info)
            entities.extend(dc_entities)

            # Extract network infrastructure from network_interfaces
            for interface in system.network_interfaces or []:
                # Extract DNS servers (skip loopback - not relevant for architecture)
                dns_entities = self._extract_dns_servers(interface)
                entities.extend(dns_entities)

                # Extract DHCP servers (skip loopback)
                dhcp_entities = self._extract_dhcp_servers(interface)
                entities.extend(dhcp_entities)

                # Extract networks (merges gateway + subnet into single network node)
                network_entities = self._extract_networks(interface)
                entities.extend(network_entities)

            # Extract VPN networks from network_profiles
            vpn_entities = self._extract_vpn_networks(system.network_profiles)
            entities.extend(vpn_entities)

            # Add source system info to each entity
            for entity in entities:
                entity["source_system"] = system.id
                entity["source_system_name"] = system.name
                entity["first_seen"] = datetime.now().isoformat()
                entity["last_seen"] = datetime.now().isoformat()

            logger.info(f"Discovered {len(entities)} network entities from system {system.name}")

        except Exception as e:
            logger.error(f"Error discovering entities from system {system.name}: {e}")

        return entities

    def aggregate_case_entities(self, case) -> List[Dict[str, Any]]:
        """
        Aggregate and deduplicate network entities across all systems in a case.

        Args:
            case: Organization model instance

        Returns:
            List of aggregated network entities with confidence scores
        """
        all_entities = []
        entity_groups = defaultdict(list)

        # Collect entities from all systems
        for system in case.systems.all():
            if system.system_info_extracted:
                entities = self.discover_from_system(system)
                all_entities.extend(entities)

        # Group entities by hostname and type for deduplication
        for entity in all_entities:
            key = f"{entity['hostname']}_{entity['type']}"
            entity_groups[key].append(entity)

        # Deduplicate and calculate confidence
        aggregated_entities = []
        for key, entities in entity_groups.items():
            if entities:
                aggregated = self._deduplicate_entities(entities)
                aggregated_entities.append(aggregated)

        logger.info(
            f"Aggregated {len(aggregated_entities)} unique entities from {len(all_entities)} total discoveries"
        )
        return aggregated_entities

    def _extract_domain_controllers(self, domain_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract domain controllers from domain_info.

        Args:
            domain_info: Domain information dictionary from system

        Returns:
            List of domain controller entities
        """
        entities = []

        if not domain_info:
            return entities

        # Extract domain controller from domain_info
        dc = domain_info.get("domain_controller", "")
        if dc and dc.strip():
            entities.append(
                {
                    "hostname": dc.strip(),
                    "type": "domain_controller",
                    "ip_addresses": [],  # Will be filled if we can resolve
                    "source": "registry",
                    "confidence": "high",
                    "domain": domain_info.get("domain", ""),
                    "is_domain_joined": domain_info.get("is_domain_joined", False),
                }
            )

        # Try to extract DC from distinguished_name if domain_controller is empty
        if not entities and domain_info.get("is_domain_joined", False):
            distinguished_name = domain_info.get("distinguished_name", "")
            if distinguished_name and "DC=" in distinguished_name:
                # Extract domain from distinguished name (e.g., DC=leaguecenter,DC=org)
                domain_parts = []
                for part in distinguished_name.split(","):
                    if part.strip().startswith("DC="):
                        domain_parts.append(part.strip()[3:])  # Remove 'DC=' prefix

                if domain_parts:
                    # Create a domain controller entity based on domain
                    domain_name = ".".join(domain_parts)
                    dc_hostname = f"DC-{domain_name}"  # Generic DC name
                    entities.append(
                        {
                            "hostname": dc_hostname,
                            "type": "domain_controller",
                            "ip_addresses": [],
                            "source": "registry",
                            "confidence": "medium",  # Lower confidence since we're inferring
                            "domain": domain_info.get("domain", ""),
                            "is_domain_joined": True,
                            "inferred": True,  # Mark as inferred
                        }
                    )

        return entities

    def _extract_dns_servers(self, interface: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract DNS servers from network interface data.

        Args:
            interface: Network interface dictionary

        Returns:
            List of DNS server entities
        """
        entities = []

        dns_servers = interface.get("dns_servers", [])
        if not dns_servers:
            return entities

        for dns_server in dns_servers:
            if dns_server and dns_server.strip():
                val = dns_server.strip()
                if self._is_loopback(val):
                    continue  # Skip loopback - not relevant for system architecture
                entities.append(
                    {
                        "hostname": val,
                        "type": "dns_server",
                        "ip_addresses": [val] if self._is_ip_address(val) else [],
                        "source": "registry",
                        "confidence": "high",
                        "interface_description": interface.get("description", ""),
                    }
                )

        return entities

    def _extract_networks(self, interface: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract network entities (merges gateway + subnet into single network node).
        Node label is CIDR (e.g., 192.168.1.0/24) when available, otherwise gateway IP.
        """
        entities = []
        seen_cidrs = set()

        ip_addresses = interface.get("ip_addresses", [])
        subnet_masks = interface.get("subnet_masks", [])
        gateways = [
            g.strip() for g in (interface.get("default_gateways") or []) if g and str(g).strip()
        ]

        # Build networks from IP + subnet mask (preferred - we get CIDR)
        for i, ip in enumerate(ip_addresses):
            if i >= len(subnet_masks):
                break
            mask = subnet_masks[i]
            subnet_info = self._calculate_subnet(ip, mask)
            if not subnet_info:
                continue
            cidr = subnet_info["cidr"]
            if cidr in seen_cidrs:
                continue
            seen_cidrs.add(cidr)

            # Include gateway IPs that fall in this subnet
            gateway_ips = []
            for gw in gateways:
                if self._is_loopback(gw):
                    continue
                if self._ip_in_network(gw, subnet_info):
                    gateway_ips.append(gw)

            entities.append(
                {
                    "hostname": cidr,  # Label = CIDR range (e.g., 192.168.1.0/24)
                    "type": "network",
                    "ip_addresses": [subnet_info["network"]],
                    "source": "registry",
                    "confidence": "high",
                    "subnet_info": subnet_info,
                    "gateway_ips": gateway_ips,
                    "interface_description": interface.get("description", ""),
                }
            )

        # Gateways without subnet info: create network node with gateway IP as label
        covered_gateways = set()
        for e in entities:
            covered_gateways.update(e.get("gateway_ips") or [])
        for gw in gateways:
            if self._is_loopback(gw):
                continue
            if gw in covered_gateways:
                continue
            covered_gateways.add(gw)
            entities.append(
                {
                    "hostname": gw,  # No CIDR - list as-is
                    "type": "network",
                    "ip_addresses": [gw],
                    "source": "registry",
                    "confidence": "medium",
                    "subnet_info": None,
                    "gateway_ips": [gw],
                    "interface_description": interface.get("description", ""),
                }
            )

        return entities

    def _extract_vpn_networks(self, network_profiles: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Extract VPN network entities from NetworkList profiles.

        Args:
            network_profiles: List of profile dicts from parse_network_list_profiles

        Returns:
            List of vpn_network entities (only profiles with inferred_type == 'vpn')
        """
        entities = []
        if not network_profiles:
            return entities

        for profile in network_profiles:
            if profile.get("inferred_type") != "vpn":
                continue
            profile_name = profile.get("profile_name", "").strip()
            if not profile_name:
                continue
            entities.append(
                {
                    "hostname": profile_name,
                    "type": "vpn_network",
                    "ip_addresses": [],
                    "source": "registry",
                    "confidence": "high",
                    "profile_guid": profile.get("profile_guid", ""),
                    "category": profile.get("category", 0),
                    "date_last_connected": profile.get("date_last_connected"),
                    "date_created": profile.get("date_created"),
                }
            )
        return entities

    def _is_loopback(self, ip: str) -> bool:
        """Check if IP is loopback (127.x.x.x, ::1). Not relevant for architecture diagrams."""
        if not ip or not str(ip).strip():
            return False
        s = str(ip).strip()
        if s == "::1":
            return True
        if s.startswith("127."):
            return True
        return False

    def _ip_in_network(self, ip: str, subnet_info: Dict[str, Any]) -> bool:
        """Check if IP belongs to the subnet."""
        try:
            import ipaddress

            cidr = subnet_info.get("cidr", "")
            if not cidr:
                return False
            network = ipaddress.IPv4Network(cidr, strict=False)
            addr = ipaddress.IPv4Address(ip)
            return addr in network
        except Exception:
            return False

    def _extract_dhcp_servers(self, interface: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract DHCP servers from network interface data.

        Args:
            interface: Network interface dictionary

        Returns:
            List of DHCP server entities
        """
        entities = []

        dhcp_server = interface.get("dhcp_server", "")
        if dhcp_server and dhcp_server.strip():
            val = dhcp_server.strip()
            if self._is_loopback(val):
                return entities  # Skip loopback
            entities.append(
                {
                    "hostname": f"DHCP-{val}",
                    "type": "dhcp_server",
                    "ip_addresses": [val],
                    "source": "registry",
                    "confidence": "high",
                    "interface_description": interface.get("description", ""),
                    "dhcp_enabled": interface.get("dhcp_enabled", False),
                }
            )

        return entities

    def _calculate_subnet(self, ip_address: str, subnet_mask: str) -> Optional[Dict[str, Any]]:
        """
        Calculate subnet information from IP address and subnet mask.

        Args:
            ip_address: IP address (e.g., "192.168.1.10")
            subnet_mask: Subnet mask (e.g., "255.255.255.0")

        Returns:
            Dictionary with subnet information or None if invalid
        """
        try:
            import ipaddress

            # Convert subnet mask to CIDR notation
            mask_int = int(ipaddress.IPv4Address(subnet_mask))
            cidr = bin(mask_int).count("1")

            # Calculate network
            network = ipaddress.IPv4Network(f"{ip_address}/{cidr}", strict=False)

            # Calculate host count manually for compatibility
            host_count = 2 ** (32 - cidr)
            usable_hosts = max(0, host_count - 2)  # Subtract network and broadcast

            return {
                "network": str(network.network_address),
                "broadcast": str(network.broadcast_address),
                "cidr": str(network),
                "host_count": host_count,
                "usable_hosts": usable_hosts,
                "subnet_mask": subnet_mask,
            }
        except Exception as e:
            logger.debug(f"Error calculating subnet for {ip_address}/{subnet_mask}: {e}")
            return None

    def _deduplicate_entities(self, entities: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Deduplicate entities and calculate confidence scores.

        Args:
            entities: List of entities with same hostname and type

        Returns:
            Single deduplicated entity with confidence score
        """
        if not entities:
            return {}

        # Use the first entity as base
        base_entity = entities[0].copy()

        # Collect all unique IP addresses
        all_ips = set()
        for entity in entities:
            all_ips.update(entity.get("ip_addresses", []))
        base_entity["ip_addresses"] = list(all_ips)

        # For network entities, merge gateway_ips
        if base_entity.get("type") == "network":
            all_gateways = set()
            for entity in entities:
                all_gateways.update(entity.get("gateway_ips", []))
            base_entity["gateway_ips"] = list(all_gateways)

        # Calculate confidence based on frequency and sources
        confidence = self._calculate_confidence(entities)
        base_entity["confidence"] = confidence

        # Update timestamps
        first_seen = min(entity.get("first_seen", "") for entity in entities)
        last_seen = max(entity.get("last_seen", "") for entity in entities)
        base_entity["first_seen"] = first_seen
        base_entity["last_seen"] = last_seen

        # Add discovery count
        base_entity["discovery_count"] = len(entities)
        base_entity["source_systems"] = [entity.get("source_system") for entity in entities]

        return base_entity

    def _calculate_confidence(self, entities: List[Dict[str, Any]]) -> str:
        """
        Calculate confidence score for a deduplicated entity.

        Args:
            entities: List of entities being deduplicated

        Returns:
            Confidence level: 'high', 'medium', or 'low'
        """
        if len(entities) >= 3:
            return "high"
        elif len(entities) == 2:
            return "medium"
        else:
            return "low"

    def _is_ip_address(self, value: str) -> bool:
        """
        Check if a string is an IP address.

        Args:
            value: String to check

        Returns:
            True if value appears to be an IP address
        """
        import re

        ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
        return bool(re.match(ip_pattern, value))

    def update_system_network_entities(self, system) -> None:
        """
        Update a system's discovered network entities and system type.

        Args:
            system: System model instance to update
        """
        try:
            # Discover entities from this system
            entities = self.discover_from_system(system)

            # Update the system's discovered entities
            system.discovered_network_entities = entities

            # Determine if this system is a domain controller
            is_dc = any(
                entity.get("type") == "domain_controller"
                and entity.get("hostname", "").lower() == system.hostname.lower()
                for entity in entities
            )
            system.is_domain_controller = is_dc

            # Determine system type based on OS and discovered entities
            system_type = self._determine_system_type(system, entities)
            system.system_type = system_type

            system.save()
            logger.info(
                f"Updated network entities for system {system.name}: {len(entities)} entities, type: {system_type}"
            )

        except Exception as e:
            logger.error(f"Error updating network entities for system {system.name}: {e}")

    def _determine_system_type(self, system, entities: List[Dict[str, Any]]) -> str:
        """
        Determine the system type based on OS and discovered entities.

        Args:
            system: System model instance
            entities: List of discovered entities

        Returns:
            System type string
        """
        # Check if this system is a domain controller
        if system.is_domain_controller:
            return "domain_controller"

        # Check OS display name for server indicators
        os_display_name = system.os_display_name or ""
        if "server" in os_display_name.lower():
            return "server"

        # Default to workstation for client OS
        return "workstation"
