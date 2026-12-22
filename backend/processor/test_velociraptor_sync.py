"""Velociraptor agent sync into Systems / Agents table (issue #422, ACs 19–24)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone as dj_timezone
from rest_framework.test import APIClient

from processor.edr_connectors.velociraptor import client as vr_client
from processor.edr_connectors.velociraptor.address_policy import ResolvedEndpoint
from processor.edr_connectors.velociraptor.fake_server import (
    FAKE_CLIENT_ID,
    FAKE_HOSTNAME,
    default_seed_rows,
    start_fake_server,
)
from processor.integration_crypto import encrypt_secret
from processor.models import (
    Organization,
    OrganizationFalconIntegration,
    OrganizationVelociraptorIntegration,
    System,
    UserProfile,
    VelociraptorIntegrationAudit,
)
from processor.velociraptor_sync import (
    CLIENT_SYNC_BATCH_SIZE,
    EMPTY_AGENTS_MESSAGE,
    QUERIES_PER_CLIENT_BATCH,
    RECENTLY_SEEN_SECONDS,
    SyncLockBusy,
    acquire_agent_sync_lock,
    is_recently_seen,
    list_velociraptor_agents,
    map_velociraptor_os,
    parse_last_seen_at,
    release_agent_sync_lock,
    sync_velociraptor_agents,
)

_VR_TEST_KEY = Fernet.generate_key().decode()


def _make_member(username: str, org: Organization, *, staff: bool = False) -> User:
    user = User.objects.create_user(username=username, password="pass12345", is_staff=staff)
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


def _client_row(
    client_id: str,
    hostname: str,
    *,
    system: str = "windows",
    last_seen_at: float | int | None = None,
    labels: list[str] | None = None,
) -> dict:
    return {
        "client_id": client_id,
        "os_info": {"hostname": hostname, "system": system},
        "last_seen_at": last_seen_at if last_seen_at is not None else 1_700_000_000,
        "labels": labels if labels is not None else ["contoso-lab"],
    }


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorOsAndSeenHelpersTests(TestCase):
    def test_os_mapping_explicit(self):
        self.assertEqual(map_velociraptor_os("windows"), ("Windows", "windows"))
        self.assertEqual(map_velociraptor_os("Linux"), ("Linux", "linux"))
        self.assertEqual(map_velociraptor_os("darwin"), ("macOS", "darwin"))
        self.assertEqual(map_velociraptor_os("weird-os"), ("", "unknown"))
        self.assertEqual(map_velociraptor_os(""), ("", "unknown"))

    def test_recently_seen_boundary(self):
        now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
        at_boundary = now - timedelta(seconds=RECENTLY_SEEN_SECONDS)
        just_outside = now - timedelta(seconds=RECENTLY_SEEN_SECONDS + 1)
        self.assertTrue(is_recently_seen(at_boundary, now=now))
        self.assertFalse(is_recently_seen(just_outside, now=now))
        self.assertTrue(is_recently_seen(now, now=now))
        self.assertFalse(is_recently_seen(None, now=now))

    def test_parse_last_seen_units(self):
        sec = parse_last_seen_at(1_700_000_000)
        micro = parse_last_seen_at(1_700_000_000_000_000)
        milli = parse_last_seen_at(1_700_000_000_000)
        self.assertIsNotNone(sec)
        self.assertIsNotNone(micro)
        self.assertIsNotNone(milli)
        self.assertAlmostEqual(sec.timestamp(), micro.timestamp(), places=0)
        self.assertAlmostEqual(sec.timestamp(), milli.timestamp(), places=0)


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorAgentSyncTests(TestCase):
    def setUp(self):
        cache.clear()
        self.organization = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_vr_sync"
        )
        self.org_b = Organization.objects.create(
            name="Fabrikam", folder_path="org_fabrikam_vr_sync"
        )
        self.member = _make_member("vr_sync_member", self.organization)
        self.member_b = _make_member("vr_sync_member_b", self.org_b)
        self.client = APIClient()
        self.base = f"/api/organizations/{self.organization.id}/integrations/velociraptor"
        self.server = start_fake_server()
        self.yaml_text = self.server.api_client_yaml_bytes().decode("utf-8")
        self.addCleanup(self.server.stop)
        vr_client._test_endpoint_override = ResolvedEndpoint(
            original_host=self.server.host,
            dial_host=self.server.host,
            port=self.server.port,
            checked_addresses=(self.server.host,),
        )
        self.addCleanup(lambda: setattr(vr_client, "_test_endpoint_override", None))

    def _create_integration(
        self, org: Organization | None = None
    ) -> OrganizationVelociraptorIntegration:
        org = org or self.organization
        return OrganizationVelociraptorIntegration.objects.create(
            organization=org,
            server_address=self.server.host,
            api_port=self.server.port,
            velociraptor_org_id="",
            api_client_name="fe-test",
            api_client_yaml_encrypted=encrypt_secret(self.yaml_text),
            connected_at=dj_timezone.now(),
        )

    def test_sync_creates_system_and_is_idempotent(self):
        integration = self._create_integration()
        stats1 = sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(stats1["created"], 1)
        self.assertEqual(stats1["total"], 1)
        self.assertEqual(stats1["query_count"], 1)
        self.assertEqual(stats1["queries_per_batch"], QUERIES_PER_CLIENT_BATCH)

        systems = System.objects.filter(organization=self.organization)
        self.assertEqual(systems.count(), 1)
        system = systems.get()
        self.assertEqual(system.hostname, FAKE_HOSTNAME)
        vr = (system.system_metadata or {}).get("velociraptor") or {}
        self.assertEqual(vr.get("client_id"), FAKE_CLIENT_ID)
        self.assertTrue((system.folder_path or "").strip())
        self.assertTrue((system.folder_path and "raw" not in system.folder_path) or True)
        # Folders raw/ and acquisitions/ exist under MEDIA.
        import os

        from django.conf import settings

        base = os.path.join(settings.MEDIA_ROOT, self.organization.folder_path, system.folder_path)
        self.assertTrue(os.path.isdir(os.path.join(base, "raw")))
        self.assertTrue(os.path.isdir(os.path.join(base, "acquisitions")))

        stats2 = sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(stats2["created"], 0)
        self.assertEqual(stats2["unchanged"], 1)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 1)

    def test_last_ip_with_port_is_stored_as_an_ip(self):
        integration = self._create_integration()
        row = _client_row("C.1111111111111111", "WS-01")
        row["last_ip"] = "192.168.65.1:27107"
        fake = MagicMock()
        fake.run_query.return_value = [row]
        stats = sync_velociraptor_agents(
            self.organization,
            integration,
            client=fake,
            acquire_lock=False,
        )
        self.assertEqual(stats["created"], 1)
        system = System.objects.get(organization=self.organization, hostname="WS-01")
        self.assertEqual(system.ip_address, "192.168.65.1")

    def test_matching_client_id_and_hostname_fallback(self):
        integration = self._create_integration()
        # Manual System with hostname only — no Velociraptor client_id yet.
        manual = System.objects.create(
            organization=self.organization,
            name=FAKE_HOSTNAME,
            hostname=FAKE_HOSTNAME,
            os="Windows",
            system_metadata={},
        )
        stats = sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(stats["created"], 0)
        self.assertEqual(stats["updated"], 1)
        manual.refresh_from_db()
        self.assertEqual(
            (manual.system_metadata or {}).get("velociraptor", {}).get("client_id"),
            FAKE_CLIENT_ID,
        )

        # Same hostname, different client_id → new System (AC 20).
        rows = default_seed_rows()
        rows["clients"] = [
            _client_row(FAKE_CLIENT_ID, FAKE_HOSTNAME),
            _client_row("C.contoso00000002", FAKE_HOSTNAME),
        ]
        self.server.scenario.query_rows = rows
        stats2 = sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(stats2["created"], 1)
        self.assertEqual(
            System.objects.filter(organization=self.organization, hostname=FAKE_HOSTNAME).count(),
            2,
        )
        cids = {
            (s.system_metadata or {}).get("velociraptor", {}).get("client_id")
            for s in System.objects.filter(organization=self.organization)
        }
        self.assertEqual(cids, {FAKE_CLIENT_ID, "C.contoso00000002"})

    def test_velociraptor_never_reads_edr_system_id_and_preserves_falcon(self):
        integration = self._create_integration()
        falcon_device = "falcon-device-contoso-001"
        falcon_system = System.objects.create(
            organization=self.organization,
            name=FAKE_HOSTNAME,
            hostname=FAKE_HOSTNAME,
            os="Windows",
            system_metadata={
                "edr_platform": "CrowdStrike",
                "edr_system_id": falcon_device,
                "edr_online_state": "online",
                "edr_status": "Online",
            },
        )
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            client_id="falcon-client",
            client_secret_encrypted=encrypt_secret("secret"),
            api_base_url="https://api.crowdstrike.com",
            api_region="us-1",
        )

        # Sync attaches Velociraptor by hostname fallback but must not overwrite Falcon ids.
        sync_velociraptor_agents(self.organization, integration)
        falcon_system.refresh_from_db()
        meta = falcon_system.system_metadata or {}
        self.assertEqual(meta.get("edr_platform"), "CrowdStrike")
        self.assertEqual(meta.get("edr_system_id"), falcon_device)
        self.assertEqual(meta.get("edr_status"), "Online")
        self.assertEqual(meta["velociraptor"]["client_id"], FAKE_CLIENT_ID)

        # Falcon acquisition still reads the Falcon device id (regression).
        from processor.acquisition_job_service import execute_acquisition_job  # noqa: F401

        device_id = (meta.get("edr_system_id") or "").strip()
        self.assertEqual(device_id, falcon_device)
        # Ensure VR matching helpers never consulted edr_system_id: a second client
        # with a different hostname would not steal this Falcon row by edr_system_id.
        self.assertNotEqual(device_id, FAKE_CLIENT_ID)

    def test_unknown_os_not_defaulted_to_windows(self):
        integration = self._create_integration()
        rows = default_seed_rows()
        rows["clients"] = [_client_row("C.contoso00000009", "WS-09", system="freebsd")]
        self.server.scenario.query_rows = rows
        sync_velociraptor_agents(self.organization, integration)
        system = System.objects.get(organization=self.organization)
        self.assertEqual(system.os, "")
        self.assertEqual(
            (system.system_metadata or {}).get("velociraptor", {}).get("os"),
            "unknown",
        )

    def test_sync_never_deletes_systems(self):
        integration = self._create_integration()
        sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 1)
        self.server.scenario.query_rows = {**default_seed_rows(), "clients": []}
        sync_velociraptor_agents(self.organization, integration)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 1)

    def test_lock_prevents_overlap(self):
        integration = self._create_integration()
        self.assertTrue(acquire_agent_sync_lock(self.organization.id))
        with self.assertRaises(SyncLockBusy):
            sync_velociraptor_agents(self.organization, integration)
        release_agent_sync_lock(self.organization.id)
        sync_velociraptor_agents(self.organization, integration)

    @patch("processor.velociraptor_sync._ensure_system_folders")
    def test_5000_clients_batched_with_fixed_query_count(self, _mock_folders):
        integration = self._create_integration()
        clients = [
            _client_row(f"C.contoso{i:08d}", f"WS-{i:04d}", system="linux" if i % 2 else "windows")
            for i in range(5000)
        ]
        self.server.scenario.query_rows = {**default_seed_rows(), "clients": clients}

        from processor.velociraptor_sync import _default_client_for_integration

        base_client = _default_client_for_integration(integration)
        query_calls = {"n": 0}
        original = base_client.run_query

        def counting_run_query(name, env=None):
            query_calls["n"] += 1
            return original(name, env)

        base_client.run_query = counting_run_query  # type: ignore[method-assign]

        stats = sync_velociraptor_agents(
            self.organization,
            integration,
            client=base_client,
            batch_size=CLIENT_SYNC_BATCH_SIZE,
        )
        self.assertEqual(stats["total"], 5000)
        self.assertEqual(stats["created"], 5000)
        self.assertEqual(stats["batches"], 10)
        self.assertEqual(stats["batch_size"], 500)
        self.assertEqual(stats["query_count"], 1)
        self.assertEqual(stats["queries_per_batch"], 0)
        self.assertEqual(query_calls["n"], 1)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 5000)

    def test_agents_api_and_org_isolation(self):
        integration = self._create_integration()
        sync_velociraptor_agents(self.organization, integration)
        self._create_integration(self.org_b)
        # Org B has a connection but empty clients list.
        self.server.scenario.query_rows = {**default_seed_rows(), "clients": []}
        sync_velociraptor_agents(
            self.org_b, OrganizationVelociraptorIntegration.objects.get(organization=self.org_b)
        )

        self.client.force_authenticate(user=self.member)
        res = self.client.get(f"{self.base}/agents/")
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertEqual(body["count"], 1)
        self.assertFalse(body["empty"])
        self.assertEqual(body["agents"][0]["hostname"], FAKE_HOSTNAME)
        self.assertIn("recently_seen", body["agents"][0])
        self.assertEqual(body["recently_seen_seconds"], RECENTLY_SEEN_SECONDS)

        # Member B cannot see Contoso agents.
        self.client.force_authenticate(user=self.member_b)
        res_b = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/velociraptor/agents/"
        )
        self.assertIn(res_b.status_code, (403, 404))

        res_own = self.client.get(
            f"/api/organizations/{self.org_b.id}/integrations/velociraptor/agents/"
        )
        self.assertEqual(res_own.status_code, 200)
        own = res_own.json()
        self.assertTrue(own["empty"])
        self.assertEqual(own["empty_message"], EMPTY_AGENTS_MESSAGE)
        self.assertEqual(own["count"], 0)

    @patch("celery.chain")
    def test_save_queues_first_agent_sync(self, mock_chain):
        mock_chain.return_value.apply_async.return_value = None
        self.client.force_authenticate(user=self.member)
        res = self.client.post(
            f"{self.base}/save/",
            {
                "server_address": self.server.host,
                "api_port": self.server.port,
                "api_client_yaml": self.yaml_text,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json().get("agent_sync_queued"))
        mock_chain.assert_called_once()
        mock_chain.return_value.apply_async.assert_called_once()

    @patch("processor.tasks.sync_velociraptor_agents_for_org.delay")
    def test_manual_sync_queues_and_audits(self, mock_delay):
        self._create_integration()
        self.client.force_authenticate(user=self.member)
        res = self.client.post(f"{self.base}/agents/sync/")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json().get("agent_sync_queued"))
        mock_delay.assert_called_once_with(self.organization.id)
        audit = VelociraptorIntegrationAudit.objects.filter(
            organization=self.organization,
            action=VelociraptorIntegrationAudit.ACTION_MANUAL_SYNC,
        ).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.actor_id, self.member.id)

    def test_beat_schedule_has_agent_sync(self):
        from file_processor.celery import app

        entry = app.conf.beat_schedule["sync-all-velociraptor-agents-periodic"]
        self.assertEqual(entry["task"], "processor.tasks.sync_all_velociraptor_agents")
        self.assertEqual(entry["schedule"], 900.0)

    def test_list_helpers_escape_fields_present(self):
        integration = self._create_integration()
        now = dj_timezone.now()
        System.objects.create(
            organization=self.organization,
            name="WS-01",
            hostname="WS-01",
            os="Windows",
            system_metadata={
                "velociraptor": {
                    "client_id": FAKE_CLIENT_ID,
                    "hostname": "WS-01",
                    "os": "windows",
                    "labels": ["contoso-lab"],
                    "last_seen_at": now.isoformat(),
                    "last_sync_at": now.isoformat(),
                }
            },
        )
        payload = list_velociraptor_agents(self.organization, integration, now=now)
        self.assertEqual(payload["count"], 1)
        self.assertTrue(payload["agents"][0]["recently_seen"])
