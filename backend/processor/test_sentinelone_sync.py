"""Tests for SentinelOne agent inventory sync (AC 14 / #467)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from .edr_connectors.sentinelone import SentinelOneConnector
from .integration_crypto import encrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System, UserProfile
from .sentinelone_sync import sync_sentinelone_hosts

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic" / "sentinelone"

_S1_TEST_KEY = Fernet.generate_key().decode()


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _json_response(status_code: int, payload, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload) if payload is not None else ""
    return resp


class SentinelOneAgentPagingTests(TestCase):
    def test_iter_agents_follows_two_page_cursor(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        calls = []

        def side_effect(method, url, **kwargs):
            params = kwargs.get("params") or {}
            calls.append(dict(params))
            self.assertEqual(str(params.get("siteIds")), SITE_ID)
            if params.get("cursor") == "SYNTHETIC-CURSOR-PAGE-2":
                return _json_response(200, _load("agents_page2.json"))
            return _json_response(200, _load("agents_page1.json"))

        session.request.side_effect = side_effect
        c.session = session

        # Page size 2 matches page1 length so nextCursor is followed (short pages stop).
        agents = c.list_all_agents(limit=2)
        self.assertEqual(len(agents), 3)
        self.assertEqual(agents[0]["computerName"], "WS-01")
        self.assertEqual(agents[0]["osArch"], "ARM64")
        self.assertEqual(agents[2]["computerName"], "dc01.contoso.com")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0].get("limit"), 2)
        self.assertNotIn("cursor", calls[0])
        self.assertEqual(calls[1].get("cursor"), "SYNTHETIC-CURSOR-PAGE-2")

    def test_agents_count_and_limit_5000_rejected(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            if url.rstrip("/").endswith("/agents/count"):
                return _json_response(200, _load("agents_count.json"))
            params = kwargs.get("params") or {}
            if int(params.get("limit") or 0) >= 5000:
                return _json_response(400, _load("agents_limit_5000_400.json"))
            return _json_response(200, _load("agents_page1.json"))

        session.request.side_effect = side_effect
        c.session = session
        self.assertEqual(c.agents_count(), 3)

        status, _body, detail = c.request(
            "GET",
            "/web/api/v2.1/agents",
            params={"limit": 5000},
            include_site=True,
        )
        self.assertEqual(status, 400)
        self.assertIn("limit", (detail or "").lower())


@override_settings(INTEGRATION_CREDENTIALS_KEY=_S1_TEST_KEY)
class SentinelOneHostSyncTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_s1_sync"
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

    def _patch_connector_inventory(self, mock_connector_cls):
        real = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        page1 = _load("agents_page1.json")["data"]
        page2 = _load("agents_page2.json")["data"]
        agents = list(page1) + list(page2)
        instance = mock_connector_cls.return_value
        instance.agents_count.return_value = 3
        instance.list_all_agents.return_value = agents
        instance.agent_to_standard_info.side_effect = lambda a: real.agent_to_standard_info(a)
        return agents

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_two_page_sync_creates_systems_and_stores_arm64(self, mock_connector_cls):
        agents = self._patch_connector_inventory(mock_connector_cls)
        stats = sync_sentinelone_hosts(self.organization, self.integration)
        self.assertEqual(stats["created"], 3)
        self.assertEqual(stats["updated"], 0)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 3)

        ws01 = System.objects.get(organization=self.organization, hostname="WS-01")
        meta = ws01.system_metadata or {}
        self.assertEqual(meta.get("edr_platform"), "SentinelOne")
        self.assertEqual(meta.get("edr_system_id"), "111222333444")
        self.assertEqual(meta.get("edr_os_arch"), "ARM64")
        self.assertEqual(meta.get("edr_primary_username"), "alice")
        self.assertEqual(meta.get("edr_windows_usernames"), ["alice"])
        self.assertEqual(ws01.system_info_source, "edr_api")
        self.assertEqual(agents[0]["osArch"], "ARM64")

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_rerun_updates_without_duplicates(self, mock_connector_cls):
        self._patch_connector_inventory(mock_connector_cls)
        first = sync_sentinelone_hosts(self.organization, self.integration)
        self.assertEqual(first["created"], 3)

        # Change a field on page1 agent 0 for the re-run.
        page1 = _load("agents_page1.json")["data"]
        page2 = _load("agents_page2.json")["data"]
        agents = list(page1) + list(page2)
        agents[0] = dict(agents[0])
        agents[0]["agentVersion"] = "24.1.0.0"
        agents[0]["networkInterfaceInet"] = "192.0.2.99"
        real = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        instance = mock_connector_cls.return_value
        instance.list_all_agents.return_value = agents
        instance.agent_to_standard_info.side_effect = lambda a: real.agent_to_standard_info(a)

        second = sync_sentinelone_hosts(self.organization, self.integration)
        self.assertEqual(second["created"], 0)
        self.assertEqual(second["updated"], 3)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 3)

        ws01 = System.objects.get(organization=self.organization, hostname="WS-01")
        self.assertIn("192.0.2.99", ws01.ip_addresses or [])
        self.assertEqual((ws01.system_metadata or {}).get("edr_agent_version"), "24.1.0.0")

    @patch("processor.sentinelone_sync.SentinelOneConnector")
    def test_manual_hostname_attach_does_not_rename(self, mock_connector_cls):
        manual = System.objects.create(
            organization=self.organization,
            name="Manual Contoso Workstation",
            hostname="WS-01",
            os="Windows",
        )
        self._patch_connector_inventory(mock_connector_cls)
        stats = sync_sentinelone_hosts(self.organization, self.integration)
        self.assertEqual(stats["created"], 2)
        self.assertEqual(stats["updated"], 1)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 3)

        manual.refresh_from_db()
        self.assertEqual(manual.name, "Manual Contoso Workstation")
        self.assertEqual(manual.hostname, "WS-01")
        meta = manual.system_metadata or {}
        self.assertEqual(meta.get("edr_system_id"), "111222333444")
        self.assertEqual(meta.get("edr_platform"), "SentinelOne")
        self.assertEqual(meta.get("edr_os_arch"), "ARM64")


@override_settings(INTEGRATION_CREDENTIALS_KEY=_S1_TEST_KEY)
class SentinelOneHostSyncApiTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_s1_api"
        )
        self.staff = User.objects.create_user(
            username="s1syncstaff", password="pass12345", is_staff=True
        )
        profile, _ = UserProfile.get_or_create_for_user(self.staff)
        profile.organization = self.organization
        profile.save(update_fields=["organization"])
        self.client = APIClient()
        self.client.force_authenticate(user=self.staff)
        self.base = f"/api/organizations/{self.organization.id}/integrations/sentinelone"

    def _mock_live_ok(self, mock_request):
        def side_effect(method, url, **kwargs):
            self.assertTrue(url.startswith(CONSOLE), url)
            if url.endswith("/user"):
                return _json_response(403, _load("user_403.json"))
            if url.rstrip("/").endswith("/agents/count"):
                return _json_response(200, _load("agents_count.json"))
            if "/agents" in url and "api-token" not in url:
                params = kwargs.get("params") or {}
                if params.get("cursor") == "SYNTHETIC-CURSOR-PAGE-2":
                    return _json_response(200, _load("agents_page2.json"))
                if params.get("limit") == 1:
                    return _json_response(200, _load("agents_page.json"))
                return _json_response(200, _load("agents_page1.json"))
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "api-token-details" in url:
                return _json_response(200, _load("api_token_details_200.json"))
            if "/rbac/roles" in url:
                return _json_response(200, _load("rbac_roles.json"))
            if "/rbac/role/" in url:
                return _json_response(200, _load("rbac_role_with_file_fetch.json"))
            if "forensics" in url:
                return _json_response(403, _load("forensics_403_license.json"))
            if "remote-scripts" in url:
                return _json_response(403, _load("remote_scripts_403_permission.json"))
            return _json_response(200, {"data": {}})

        mock_request.side_effect = side_effect

    @patch("processor.edr_connectors.sentinelone.time.sleep")
    @patch("processor.views_sentinelone.refresh_and_store_capabilities")
    @patch("processor.tasks.refresh_sentinelone_capabilities_for_org.delay")
    @patch("processor.tasks.sync_sentinelone_hosts_for_org.delay")
    @patch("requests.Session.request")
    def test_save_queues_host_sync(self, mock_request, mock_host_delay, _cap_delay, _caps, _sleep):
        self._mock_live_ok(mock_request)
        res = self.client.put(
            f"{self.base}/",
            {
                "selection": "console_url",
                "console_url": CONSOLE,
                "site_id": SITE_ID,
                "api_token": FAKE_TOKEN,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body.get("host_sync_queued"))
        mock_host_delay.assert_called_once_with(self.organization.id)

    @patch("processor.tasks.sync_sentinelone_hosts_for_org.delay")
    def test_sync_now_queues_host_sync(self, mock_delay):
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() + timedelta(days=90),
            connected_at=timezone.now(),
        )
        res = self.client.post(f"{self.base}/sync/")
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body.get("ok"))
        self.assertTrue(body.get("host_sync_queued"))
        mock_delay.assert_called_once_with(self.organization.id)

    def test_sync_now_stops_when_expired(self):
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() - timedelta(days=1),
            connected_at=timezone.now(),
        )
        res = self.client.post(f"{self.base}/sync/")
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.json().get("error"), "token expired")

    @patch("processor.sentinelone_activities.sync_sentinelone_activities")
    @patch("processor.sentinelone_alerts.sync_sentinelone_threats_and_alerts")
    @patch("processor.sentinelone_sync.sync_sentinelone_hosts")
    @patch("processor.sentinelone_capabilities.read_and_store_token_expiry")
    def test_sync_task_runs_inventory(self, mock_expiry, mock_sync, mock_alerts, mock_activities):
        from .sentinelone_capabilities import EXPIRY_OK
        from .tasks import sync_sentinelone_hosts_for_org

        mock_expiry.return_value = EXPIRY_OK
        mock_sync.return_value = {"created": 3, "updated": 0, "total": 3}
        mock_alerts.return_value = {
            "skipped": False,
            "threats": 0,
            "alerts": 0,
            "indexed": 0,
        }
        mock_activities.return_value = {
            "skipped": False,
            "activities": 0,
            "indexed": 0,
            "activities_high_water_mark": None,
        }
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_expires_at=timezone.now() + timedelta(days=90),
            connected_at=timezone.now(),
        )
        sync_sentinelone_hosts_for_org(self.organization.id)
        mock_sync.assert_called_once()
        mock_alerts.assert_called_once()
        mock_activities.assert_called_once()
        integration = OrganizationSentinelOneIntegration.objects.get(organization=self.organization)
        self.assertIsNotNone(integration.last_sync_at)
        self.assertEqual(integration.last_error, "")
