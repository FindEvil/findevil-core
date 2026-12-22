"""SentinelOne and Falcon IP flattening, adapter sync, and list-repr cleanup."""

from __future__ import annotations

import json
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone

from .crowdstrike_sync import sync_falcon_hosts
from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .edr_connectors.edr_ip_facts import is_ip_address
from .edr_connectors.sentinelone import SentinelOneConnector
from .falcon_crypto import encrypt_secret
from .models import (
    Organization,
    OrganizationFalconIntegration,
    OrganizationSentinelOneIntegration,
    System,
)
from .sentinelone_sync import sync_sentinelone_hosts

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
FALCON_BASE = "https://api.crowdstrike.com"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic"
_TEST_KEY = Fernet.generate_key().decode()


def _load(relative: str) -> dict:
    return json.loads((FIXTURES / relative).read_text(encoding="utf-8"))


def _assert_flat_ips(test: TestCase, ips: list[str]) -> None:
    test.assertTrue(ips)
    for ip in ips:
        test.assertIsInstance(ip, str)
        test.assertNotIn("[", ip)
        test.assertNotIn("]", ip)
        test.assertTrue(is_ip_address(ip), ip)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_TEST_KEY)
class SentinelOneNetworkFactTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_ip_facts",
        )
        self.integration = OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            site_name="Contoso Site",
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() + timedelta(days=90),
            connected_at=timezone.now(),
        )
        self.connector = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)

    def test_list_inet_flattens_roles_and_adapters(self):
        agent = _load("sentinelone/agent_list_inet.json")
        info = self.connector.agent_to_standard_info(agent)

        _assert_flat_ips(self, info["ip_addresses"])
        self.assertEqual(
            info["ip_addresses"],
            ["172.16.5.10", "172.16.5.11", "172.114.10.20", "2001:db8::10"],
        )
        self.assertEqual(info["ip_roles"]["gateway_visible"], "172.114.10.20")
        self.assertEqual(info["ip_roles"]["last_reported"], "172.16.5.10")

        ethernet, wifi = info["network_interfaces"]
        self.assertEqual(ethernet["name"], "Ethernet")
        self.assertEqual(ethernet["description"], "Ethernet")
        self.assertEqual(ethernet["mac_address"], "02:00:00:00:00:01")
        self.assertEqual(ethernet["ip_addresses"], ["172.16.5.10", "2001:db8::10"])
        self.assertEqual(ethernet["default_gateways"], ["172.16.5.1"])
        self.assertEqual(ethernet["source"], "edr_api")
        self.assertEqual(wifi["name"], "Wi-Fi")
        self.assertEqual(wifi["mac_address"], "02:00:00:00:00:02")
        self.assertEqual(wifi["ip_addresses"], ["172.16.5.11"])

    def test_string_inet_stays_a_single_ip(self):
        agent = _load("sentinelone/agents_page1.json")["data"][0]
        info = self.connector.agent_to_standard_info(agent)
        _assert_flat_ips(self, info["ip_addresses"])
        self.assertIn("192.0.2.10", info["ip_addresses"])
        self.assertEqual(info["ip_roles"]["gateway_visible"], "192.0.2.1")
        self.assertEqual(info["ip_roles"]["last_reported"], "192.0.2.10")
        self.assertEqual(info["network_interfaces"], [])

    def test_tuple_inet_flattens(self):
        agent = _load("sentinelone/agent_list_inet.json")
        agent = dict(agent)
        agent["networkInterfaceInet"] = ("172.16.5.10",)
        agent["networkInterfaces"] = []
        info = self.connector.agent_to_standard_info(agent)
        self.assertEqual(info["ip_addresses"][0], "172.16.5.10")
        self.assertNotIn("[", info["ip_addresses"][0])

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_sync_stores_flat_ips_roles_and_adapters(self, mock_connector_cls):
        agent = _load("sentinelone/agent_list_inet.json")
        instance = mock_connector_cls.return_value
        instance.agents_count.return_value = 1
        instance.list_all_agents.return_value = [agent]
        instance.agent_to_standard_info.side_effect = self.connector.agent_to_standard_info

        stats = sync_sentinelone_hosts(self.organization, self.integration)
        self.assertEqual(stats["created"], 1)

        system = System.objects.get(organization=self.organization, hostname="WS-01")
        _assert_flat_ips(self, system.ip_addresses)
        self.assertEqual(system.ip_addresses[0], "172.16.5.10")
        self.assertEqual(system.ip_address, "172.16.5.10")
        self.assertEqual(system.network_interfaces[0]["name"], "Ethernet")
        self.assertEqual(system.network_interfaces[0]["mac_address"], "02:00:00:00:00:01")
        meta = system.system_metadata or {}
        self.assertEqual(meta["edr_external_ip"], "172.114.10.20")
        self.assertEqual(meta["edr_last_ip_to_mgmt"], "172.16.5.10")
        self.assertEqual(meta["edr_network_interfaces"][1]["name"], "Wi-Fi")

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_sync_clears_role_keys_when_the_agent_omits_them(self, mock_connector_cls):
        System.objects.create(
            organization=self.organization,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
            system_metadata={
                "edr_system_id": "111222333446",
                "edr_external_ip": "192.0.2.9",
                "edr_last_ip_to_mgmt": "192.0.2.8",
            },
        )
        agent = _load("sentinelone/agent_list_inet.json")
        agent = dict(agent)
        agent.pop("externalIp", None)
        agent.pop("lastIpToMgmt", None)
        instance = mock_connector_cls.return_value
        instance.agents_count.return_value = 1
        instance.list_all_agents.return_value = [agent]
        instance.agent_to_standard_info.side_effect = self.connector.agent_to_standard_info

        sync_sentinelone_hosts(self.organization, self.integration)
        system = System.objects.get(organization=self.organization, hostname="WS-01")
        meta = system.system_metadata or {}
        self.assertNotIn("edr_external_ip", meta)
        self.assertNotIn("edr_last_ip_to_mgmt", meta)

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_sync_keeps_registry_interfaces(self, mock_connector_cls):
        System.objects.create(
            organization=self.organization,
            name="Manual Contoso Workstation",
            hostname="WS-01",
            os="Windows",
            network_interfaces=[
                {
                    "description": "Registry NIC",
                    "mac_address": "02:00:00:00:00:09",
                    "ip_addresses": ["192.0.2.50"],
                }
            ],
        )
        agent = _load("sentinelone/agent_list_inet.json")
        instance = mock_connector_cls.return_value
        instance.agents_count.return_value = 1
        instance.list_all_agents.return_value = [agent]
        instance.agent_to_standard_info.side_effect = self.connector.agent_to_standard_info

        sync_sentinelone_hosts(self.organization, self.integration)
        system = System.objects.get(organization=self.organization, hostname="WS-01")
        self.assertEqual(system.name, "Manual Contoso Workstation")
        self.assertEqual(system.network_interfaces[0]["description"], "Registry NIC")
        meta = system.system_metadata or {}
        self.assertEqual(meta["edr_network_interfaces"][0]["name"], "Ethernet")
        self.assertEqual(meta["edr_network_interfaces"][0]["mac_address"], "02:00:00:00:00:01")


@override_settings(INTEGRATION_CREDENTIALS_KEY=_TEST_KEY)
class FalconNetworkFactTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_falcon_ips",
        )
        self.integration = OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url=FALCON_BASE,
            client_id="contoso-falcon-client",
            client_secret_encrypted=encrypt_secret("synthetic-falcon-secret"),
        )
        self.connector = CrowdStrikeConnector(
            FALCON_BASE,
            {"client_id": "contoso-falcon-client", "client_secret": "synthetic-falcon-secret"},
        )

    def test_device_entity_uses_device_level_mac_and_local_ip(self):
        device = _load("crowdstrike/device_adapters.json")
        self.assertNotIn("network_interfaces", device)
        info = self.connector.device_to_standard_info(device)
        _assert_flat_ips(self, info["ip_addresses"])
        self.assertEqual(info["ip_addresses"], ["172.16.5.10", "203.0.113.10"])
        self.assertEqual(info["ip_roles"]["gateway_visible"], "203.0.113.10")
        self.assertNotIn("last_reported", info["ip_roles"])
        adapter = info["network_interfaces"][0]
        self.assertEqual(len(info["network_interfaces"]), 1)
        self.assertEqual(adapter["name"], "")
        self.assertEqual(adapter["mac_address"], "02-00-00-00-00-01")
        self.assertEqual(adapter["ip_addresses"], ["172.16.5.10"])
        self.assertEqual(adapter["source"], "edr_api")

    def test_connection_mac_is_used_when_mac_address_is_absent(self):
        device = _load("crowdstrike/device_adapters.json")
        device = dict(device)
        device.pop("mac_address")
        info = self.connector.device_to_standard_info(device)
        self.assertEqual(info["network_interfaces"][0]["mac_address"], "02-00-00-00-00-01")

    def test_interface_list_still_flattens_when_the_payload_includes_one(self):
        device = _load("crowdstrike/device_adapters.json")
        device = dict(device)
        device["network_interfaces"] = [
            {
                "interface_alias": "Ethernet",
                "mac_address": "02-00-00-00-00-02",
                "ip_address": ["172.16.5.10", "172.16.5.11"],
            }
        ]
        info = self.connector.device_to_standard_info(device)
        self.assertEqual(
            info["ip_addresses"],
            ["172.16.5.10", "203.0.113.10", "172.16.5.11"],
        )
        adapter = info["network_interfaces"][0]
        self.assertEqual(adapter["name"], "Ethernet")
        self.assertEqual(adapter["mac_address"], "02-00-00-00-00-02")
        self.assertEqual(adapter["ip_addresses"], ["172.16.5.10", "172.16.5.11"])

    def test_device_without_mac_or_local_ip_has_no_adapter_row(self):
        device = _load("crowdstrike/device_adapters.json")
        device = dict(device)
        device.pop("mac_address")
        device.pop("connection_mac_address")
        device.pop("local_ip")
        info = self.connector.device_to_standard_info(device)
        self.assertEqual(info["ip_addresses"], ["203.0.113.10"])
        self.assertEqual(info["network_interfaces"], [])

    @patch("processor.crowdstrike_sync.CrowdStrikeConnector")
    def test_sync_stores_adapters_without_s1_roles(self, mock_connector_cls):
        device = _load("crowdstrike/device_adapters.json")
        instance = mock_connector_cls.return_value
        instance.authenticate.return_value = True
        instance.list_all_devices.return_value = [device]
        instance.get_online_states.return_value = {device["device_id"]: "online"}
        instance.device_to_standard_info.side_effect = self.connector.device_to_standard_info

        stats = sync_falcon_hosts(self.organization, self.integration)
        self.assertEqual(stats["created"], 1)

        system = System.objects.get(organization=self.organization, hostname="WS-01")
        _assert_flat_ips(self, system.ip_addresses)
        self.assertEqual(system.network_interfaces[0]["mac_address"], "02-00-00-00-00-01")
        self.assertEqual(system.network_interfaces[0]["ip_addresses"], ["172.16.5.10"])
        meta = system.system_metadata or {}
        self.assertEqual(meta["edr_external_ip"], "203.0.113.10")
        self.assertNotIn("edr_last_ip_to_mgmt", meta)
        self.assertEqual(meta["edr_network_interfaces"][0]["mac_address"], "02-00-00-00-00-01")

    @patch("processor.crowdstrike_sync.CrowdStrikeConnector")
    def test_sync_clears_stale_external_ip(self, mock_connector_cls):
        System.objects.create(
            organization=self.organization,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
            system_metadata={
                "edr_system_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "edr_external_ip": "192.0.2.9",
                "edr_last_ip_to_mgmt": "192.0.2.8",
            },
        )
        device = _load("crowdstrike/device_adapters.json")
        device = dict(device)
        device.pop("external_ip")
        instance = mock_connector_cls.return_value
        instance.authenticate.return_value = True
        instance.list_all_devices.return_value = [device]
        instance.get_online_states.return_value = {device["device_id"]: "online"}
        instance.device_to_standard_info.side_effect = self.connector.device_to_standard_info

        sync_falcon_hosts(self.organization, self.integration)
        system = System.objects.get(organization=self.organization, hostname="WS-01")
        meta = system.system_metadata or {}
        self.assertNotIn("edr_external_ip", meta)
        self.assertNotIn("edr_last_ip_to_mgmt", meta)


class ListReprCleanupTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            name="Contoso",
            folder_path="org_contoso_ip_cleanup",
        )

    def _system(self, **kwargs) -> System:
        defaults = {
            "organization": self.organization,
            "name": "WS-01",
            "hostname": "WS-01",
            "os": "Windows",
        }
        defaults.update(kwargs)
        return System.objects.create(**defaults)

    def test_command_rewrites_list_repr_and_is_idempotent(self):
        system = self._system(
            ip_addresses=["['172.16.5.10', '172.114.10.20']", "192.0.2.1"],
            network_interfaces=[
                {
                    "name": "Ethernet",
                    "description": "Ethernet",
                    "mac_address": "02:00:00:00:00:01",
                    "ip_addresses": ["['172.16.5.11']"],
                    "source": "edr_api",
                }
            ],
            system_metadata={
                "edr_ip_roles": {"gateway_visible": "['172.114.10.20']"},
                "edr_external_ip": "['172.114.10.20']",
                "edr_last_ip_to_mgmt": "['172.16.5.10']",
                "edr_network_interfaces": [
                    {"name": "Ethernet", "ip_addresses": ["('172.16.5.11',)"]}
                ],
            },
        )
        out = StringIO()
        call_command("cleanup_list_repr_ips", stdout=out)
        text = out.getvalue()
        self.assertIn("Updated 1 system(s).", text)
        self.assertNotIn("WS-01", text)
        self.assertNotIn("172.16.5.10", text)

        system.refresh_from_db()
        self.assertEqual(
            system.ip_addresses,
            ["172.16.5.10", "172.114.10.20", "192.0.2.1"],
        )
        self.assertEqual(system.ip_address, "172.16.5.10")
        self.assertEqual(system.network_interfaces[0]["ip_addresses"], ["172.16.5.11"])
        meta = system.system_metadata
        self.assertEqual(meta["edr_ip_roles"]["gateway_visible"], "172.114.10.20")
        self.assertEqual(meta["edr_external_ip"], "172.114.10.20")
        self.assertEqual(meta["edr_last_ip_to_mgmt"], "172.16.5.10")
        self.assertEqual(meta["edr_network_interfaces"][0]["ip_addresses"], ["172.16.5.11"])

        again = StringIO()
        call_command("cleanup_list_repr_ips", stdout=again)
        self.assertIn("Updated 0 system(s).", again.getvalue())

    def test_dry_run_does_not_write(self):
        system = self._system(ip_addresses=["['192.0.2.10']"])
        out = StringIO()
        call_command("cleanup_list_repr_ips", "--dry-run", stdout=out)
        self.assertIn("Would update 1 system(s).", out.getvalue())
        system.refresh_from_db()
        self.assertEqual(system.ip_addresses, ["['192.0.2.10']"])
        self.assertIsNone(system.ip_address)

    def test_plain_strings_and_other_organizations_stay(self):
        kept = self._system(ip_addresses=["192.0.2.10", "not-an-ip"])
        other_org = Organization.objects.create(name="Fabrikam", folder_path="org_fabrikam_ips")
        other = System.objects.create(
            organization=other_org,
            name="HOST-A",
            hostname="HOST-A",
            os="Windows",
            ip_addresses=["['198.51.100.10']"],
        )
        out = StringIO()
        call_command(
            "cleanup_list_repr_ips",
            "--organization-id",
            str(self.organization.id),
            stdout=out,
        )
        self.assertIn("Updated 0 system(s).", out.getvalue())
        kept.refresh_from_db()
        other.refresh_from_db()
        self.assertEqual(kept.ip_addresses, ["192.0.2.10", "not-an-ip"])
        self.assertEqual(other.ip_addresses, ["['198.51.100.10']"])

    def test_existing_primary_ip_is_not_replaced(self):
        system = self._system(
            ip_address="192.0.2.8",
            ip_addresses=["['172.16.5.10']"],
        )
        call_command("cleanup_list_repr_ips", stdout=StringIO())
        system.refresh_from_db()
        self.assertEqual(system.ip_addresses, ["172.16.5.10"])
        self.assertEqual(system.ip_address, "192.0.2.8")
