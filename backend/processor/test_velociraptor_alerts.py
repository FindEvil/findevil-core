"""Velociraptor alert import and Alerts API (issue #423, ACs 25–27, 13, 24)."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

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
    FAKE_FLOW_ID,
    default_seed_rows,
    start_fake_server,
)
from processor.integration_crypto import encrypt_secret
from processor.models import (
    Organization,
    OrganizationVelociraptorIntegration,
    UserProfile,
    VelociraptorAlert,
    VelociraptorIntegrationAudit,
)
from processor.velociraptor_alerts import (
    EMPTY_ALERTS_MESSAGE,
    AlertImportLockBusy,
    acquire_alert_import_lock,
    import_velociraptor_alerts,
    list_velociraptor_alerts,
    release_alert_import_lock,
)
from processor.velociraptor_sync import sync_velociraptor_agents

_VR_TEST_KEY = Fernet.generate_key().decode()


def _make_member(username: str, org: Organization, *, staff: bool = False) -> User:
    user = User.objects.create_user(username=username, password="pass12345", is_staff=staff)
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


@override_settings(INTEGRATION_CREDENTIALS_KEY=_VR_TEST_KEY)
class VelociraptorAlertImportTests(TestCase):
    def setUp(self):
        cache.clear()
        self.organization = Organization.objects.create(
            name="Contoso", folder_path="org_contoso_vr_alerts"
        )
        self.org_b = Organization.objects.create(
            name="Fabrikam", folder_path="org_fabrikam_vr_alerts"
        )
        self.member = _make_member("vr_alerts_member", self.organization)
        self.member_b = _make_member("vr_alerts_member_b", self.org_b)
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

    def _create_integration(self, org: Organization | None = None):
        org = org or self.organization
        return OrganizationVelociraptorIntegration.objects.create(
            organization=org,
            server_address=self.server.host,
            api_port=self.server.port,
            api_client_yaml_encrypted=encrypt_secret(self.yaml_text),
            api_client_name="fe-test",
        )

    def test_import_before_agent_sync_links_after_sync(self):
        """Alerts stored before the client System exists must link when agents sync."""
        integration = self._create_integration()
        import_velociraptor_alerts(self.organization, integration)
        client_alert = VelociraptorAlert.objects.get(
            organization=self.organization, client_id=FAKE_CLIENT_ID
        )
        self.assertIsNone(client_alert.system_id)

        sync_result = sync_velociraptor_agents(self.organization, integration)
        self.assertGreaterEqual(sync_result.get("alerts_linked", 0), 1)

        client_alert.refresh_from_db()
        self.assertIsNotNone(client_alert.system_id)

    def test_import_dedupes_and_links_system(self):
        integration = self._create_integration()
        sync_velociraptor_agents(self.organization, integration)
        stats = import_velociraptor_alerts(self.organization, integration)
        self.assertGreaterEqual(stats["inserted"], 2)
        first_total = VelociraptorAlert.objects.filter(organization=self.organization).count()

        stats2 = import_velociraptor_alerts(self.organization, integration)
        self.assertEqual(stats2["inserted"], 0)
        self.assertEqual(
            VelociraptorAlert.objects.filter(organization=self.organization).count(),
            first_total,
        )

        client_alert = VelociraptorAlert.objects.get(
            organization=self.organization, client_id=FAKE_CLIENT_ID
        )
        self.assertIsNotNone(client_alert.system_id)
        server_alert = VelociraptorAlert.objects.get(
            organization=self.organization, name="contoso-server-alert"
        )
        self.assertEqual(server_alert.client_id, "")
        self.assertIsNone(server_alert.system_id)

    def test_incremental_cursor_uses_overlap(self):
        integration = self._create_integration()
        now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        integration.alerts_high_water_mark = now
        integration.save(update_fields=["alerts_high_water_mark", "updated_at"])

        from processor.velociraptor_alerts import _default_client_for_integration

        vr = _default_client_for_integration(integration)
        captured: list[dict] = []

        def capture_query(name, env=None):
            captured.append(dict(env or {}))
            return []

        vr.run_query = capture_query  # type: ignore[method-assign]
        import_velociraptor_alerts(self.organization, integration, client=vr, acquire_lock=False)
        self.assertEqual(len(captured), 1)
        start = int(captured[0]["StartTime"])
        end = int(captured[0]["EndTime"])
        self.assertLess(start, int(now.timestamp()))

    def test_delete_connection_keeps_alerts(self):
        integration = self._create_integration()
        import_velociraptor_alerts(self.organization, integration)
        self.assertTrue(VelociraptorAlert.objects.filter(organization=self.organization).exists())
        alert_id = VelociraptorAlert.objects.filter(organization=self.organization).first().id
        integration.delete()
        self.assertTrue(VelociraptorAlert.objects.filter(id=alert_id).exists())

    def test_org_isolation_alerts_api(self):
        integration = self._create_integration()
        import_velociraptor_alerts(self.organization, integration)
        self._create_integration(self.org_b)

        self.client.force_authenticate(user=self.member)
        res = self.client.get(f"{self.base}/alerts/")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertGreater(res.json()["total"], 0)

        self.client.force_authenticate(user=self.member_b)
        res_b = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/velociraptor/alerts/"
        )
        self.assertIn(res_b.status_code, (403, 404))

        res_own = self.client.get(
            f"/api/organizations/{self.org_b.id}/integrations/velociraptor/alerts/"
        )
        self.assertEqual(res_own.status_code, 200)
        self.assertEqual(res_own.json()["total"], 0)
        self.assertEqual(res_own.json()["empty_message"], EMPTY_ALERTS_MESSAGE)

    def test_alerts_list_without_connection(self):
        integration = self._create_integration()
        import_velociraptor_alerts(self.organization, integration)
        total = VelociraptorAlert.objects.filter(organization=self.organization).count()
        integration.delete()

        self.client.force_authenticate(user=self.member)
        res = self.client.get(f"{self.base}/alerts/")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(res.json()["total"], total)

    def test_lock_prevents_overlap(self):
        integration = self._create_integration()
        self.assertTrue(acquire_alert_import_lock(self.organization.id))
        with self.assertRaises(AlertImportLockBusy):
            import_velociraptor_alerts(self.organization, integration)
        release_alert_import_lock(self.organization.id)
        import_velociraptor_alerts(self.organization, integration)

    @patch("celery.chain")
    def test_save_queues_first_alert_import(self, mock_chain):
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
        self.assertTrue(res.json().get("alert_import_queued"))
        self.assertTrue(res.json().get("agent_sync_queued"))
        mock_chain.assert_called_once()
        mock_chain.return_value.apply_async.assert_called_once()

    @patch("processor.tasks.import_velociraptor_alerts_for_org.delay")
    def test_manual_import_audits(self, mock_delay):
        self._create_integration()
        self.client.force_authenticate(user=self.member)
        res = self.client.post(f"{self.base}/alerts/import/")
        self.assertEqual(res.status_code, 200, res.content)
        mock_delay.assert_called_once_with(self.organization.id)
        audit = VelociraptorIntegrationAudit.objects.filter(
            organization=self.organization,
            action=VelociraptorIntegrationAudit.ACTION_ALERT_IMPORT,
        ).first()
        self.assertIsNotNone(audit)
        self.assertEqual(audit.actor_id, self.member.id)

    def test_beat_schedule_has_alert_import(self):
        from file_processor.celery import app

        entry = app.conf.beat_schedule["import-all-velociraptor-alerts-periodic"]
        self.assertEqual(entry["task"], "processor.tasks.import_all_velociraptor_alerts")
        self.assertEqual(entry["schedule"], 300.0)

    def test_list_payload_truncation_flag(self):
        integration = self._create_integration()
        huge = "x" * 100_000
        rows = default_seed_rows()
        rows["alerts_source"] = [
            {
                "client_id": FAKE_CLIENT_ID,
                "name": "big-event",
                "timestamp": int(dj_timezone.now().timestamp()),
                "artifact": "Server.Internal.Alerts",
                "event_data": {"blob": huge},
                "flow_id": FAKE_FLOW_ID,
            }
        ]
        self.server.scenario.query_rows = rows
        import_velociraptor_alerts(self.organization, integration)
        payload = list_velociraptor_alerts(self.organization, integration)
        alert = next(a for a in payload["alerts"] if a["name"] == "big-event")
        self.assertTrue(alert["event_data_truncated"])
