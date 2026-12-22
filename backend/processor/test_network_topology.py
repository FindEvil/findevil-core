"""Tests for network topology deduplication, forensic enrichment, and API views."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, System
from processor.network_topology_enrichment import (
    _query_firewall_services,
    canonical_system_display_name,
    canonical_system_key,
    extract_host_interfaces,
    extract_public_ips,
    infer_system_node_type,
    is_public_ip,
    sanitize_forensic_timestamp,
)
from processor.test_tenant_permissions import make_tenant


class NetworkTopologyHelpersTests(TestCase):
    def test_canonical_system_key_strips_acquisition_timestamp(self):
        s1 = System(id=1, name="20260909153636-LELCO1D-RAPATE1", hostname="")
        s2 = System(id=2, name="LELCO1D-RAPATE1", hostname="LELCO1D-RAPATE1")
        self.assertEqual(canonical_system_key(s1), "lelco1d-rapate1")
        self.assertEqual(canonical_system_key(s2), "lelco1d-rapate1")
        self.assertEqual(canonical_system_display_name(s1), "LELCO1D-RAPATE1")

    def test_sanitize_forensic_timestamp_drops_epoch_artifacts(self):
        self.assertIsNone(sanitize_forensic_timestamp("1620-08-16T04:50:37.299711+00:00"))
        self.assertEqual(
            sanitize_forensic_timestamp("2026-09-09T15:36:36Z"),
            "2026-09-09T15:36:36+00:00",
        )
        self.assertIsNone(sanitize_forensic_timestamp(""))

    def test_infer_system_node_type_uses_os_display_name(self):
        srv = System(
            id=1,
            name="APP01",
            os="Windows",
            os_display_name="Windows Server 2022 Standard",
            system_type="unknown",
        )
        ws = System(
            id=2,
            name="WS01",
            os="Windows",
            os_display_name="Windows 10 Pro",
            system_type="unknown",
        )
        dc = System(
            id=3,
            name="DC01",
            os="Windows",
            os_display_name="Windows Server 2022",
            is_domain_controller=True,
        )
        self.assertEqual(infer_system_node_type(srv), "server")
        self.assertEqual(infer_system_node_type(ws), "workstation")
        self.assertEqual(infer_system_node_type(dc), "domain_controller")

    def test_public_ip_and_interface_extraction(self):
        self.assertFalse(is_public_ip("10.1.45.23"))
        self.assertFalse(is_public_ip("192.168.64.1"))
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertTrue(is_public_ip("71.191.83.245"))
        self.assertTrue(is_public_ip("208.67.220.220"))
        self.assertEqual(extract_public_ips(["10.1.1.1", "71.191.83.245"]), ["71.191.83.245"])

        s = System(
            id=1,
            name="WS01",
            network_interfaces=[
                {
                    "description": "Intel Ethernet",
                    "mac_address": "00:11:22:33:44:55",
                    "ip_addresses": ["10.1.45.23"],
                    "default_gateways": ["10.1.45.1"],
                    "dns_servers": ["10.1.1.19"],
                    "dhcp_server": "10.1.1.19",
                    "dhcp_enabled": True,
                }
            ],
        )
        ifaces = extract_host_interfaces([s])
        self.assertEqual(len(ifaces), 1)
        self.assertEqual(ifaces[0]["mac_address"], "00:11:22:33:44:55")
        self.assertEqual(ifaces[0]["gateways"], ["10.1.45.1"])

    @patch("processor.network_topology_enrichment._safe_search")
    def test_firewall_services_parse_reg_sz_with_keywords(self, search):
        search.return_value = [
            {
                "system_name": "WS-01",
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "key_path": (
                    r"ControlSet001\Services\SharedAccess\Parameters"
                    r"\FirewallPolicy\FirewallRules"
                ),
                "data": (
                    "v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=443|"
                    "Name=Example HTTPS|App=C:\\Windows\\System32\\svchost.exe"
                ),
            }
        ]
        services = _query_firewall_services(MagicMock(), ["contoso"], {"ws-01": "ws-01"})
        self.assertIn("ws-01", services)
        self.assertTrue(services["ws-01"])


class NetworkDiagramApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Beta IR", folder_path="Beta_IR")
        self.user = make_tenant("analyst", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

        self.ws1 = System.objects.create(
            organization=self.org,
            name="LELCO1D-MAORTI1",
            hostname="LELCO1D-MAORTI1",
            os="Windows",
            os_display_name="Windows 10 Pro",
            domain="llcp.com",
            ip_addresses=["10.1.45.23"],
            network_interfaces=[
                {
                    "ip_addresses": ["10.1.45.23"],
                    "subnet_masks": ["255.255.255.0"],
                    "dns_servers": ["10.1.1.19"],
                    "default_gateways": ["10.1.45.1"],
                    "dhcp_server": "10.1.1.19",
                }
            ],
            domain_info={
                "domain": "llcp.com",
                "is_domain_joined": True,
                "domain_controller": "DC01",
            },
            system_type="workstation",
            system_info_extracted=True,
        )
        self.ws1_dup = System.objects.create(
            organization=self.org,
            name="20260909153636-LELCO1D-MAORTI1",
            hostname="",
            os="Windows",
            os_display_name="Windows 10 Pro",
            domain="llcp.com",
            ip_addresses=["10.1.45.23", "71.191.83.245"],
            system_type="workstation",
            system_info_extracted=True,
        )
        self.srv = System.objects.create(
            organization=self.org,
            name="DC01",
            hostname="DC01",
            os="Windows",
            os_display_name="Windows Server 2022",
            domain="llcp.com",
            ip_addresses=["10.1.1.10"],
            is_domain_controller=True,
            system_type="domain_controller",
            system_info_extracted=True,
        )

    @patch("processor.network_topology_enrichment.get_es_client")
    def test_organization_network_diagram_dedup_and_edges(self, mock_es_factory):
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {"hits": {"hits": []}}

        resp = self.client.get(f"/api/organizations/{self.org.id}/network-diagram/")
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()

        self.assertEqual(payload["metadata"]["organization_name"], "Beta IR")
        self.assertEqual(payload["metadata"]["case_name"], "Beta IR")
        self.assertEqual(payload["metadata"]["total_systems"], 2)
        self.assertEqual(payload["metadata"]["raw_systems"], 3)

        ws_nodes = [n for n in payload["nodes"] if n["type"] == "workstation"]
        self.assertEqual(len(ws_nodes), 1)
        self.assertEqual(ws_nodes[0]["data"]["acquisition_count"], 2)

        edge_types = {e["type"] for e in payload["edges"]}
        self.assertIn("dns_client", edge_types)
        self.assertIn("network_member", edge_types)
        self.assertIn("dhcp_client", edge_types)
        self.assertIn("domain_member", edge_types)
        self.assertIn("wan_uplink", edge_types)
        self.assertTrue(any(n["type"] == "internet" for n in payload["nodes"]))
