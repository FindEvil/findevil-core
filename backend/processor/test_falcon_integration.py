"""Tests for CrowdStrike Falcon case integration API and sync."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_crypto import encrypt_secret
from .models import Organization, OrganizationFalconIntegration, System, UserProfile


class CrowdStrikeOnlineStateTests(TestCase):
    def test_get_online_states_parses_resources(self):
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        connector.authenticated = True
        connector.access_token = "t"
        connector.session.headers.update({"Authorization": "Bearer t"})

        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {
            "resources": [
                {"id": "a" * 32, "state": "offline"},
                {"id": "b" * 32, "state": "online"},
            ]
        }
        connector.session = MagicMock()
        connector.session.request.return_value = mock_resp

        out = connector.get_online_states(["a" * 32, "b" * 32])
        self.assertEqual(out.get("a" * 32), "offline")
        self.assertEqual(out.get("b" * 32), "online")
        args, kwargs = connector.session.request.call_args
        self.assertIn("online-state", args[1])


class CrowdStrikeEntityQueryParamsTests(TestCase):
    """GET /devices/entities/devices/v1 requires repeated ids= query params."""

    def test_list_all_devices_passes_repeated_ids_not_csv(self):
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        connector.authenticated = True
        connector.access_token = "t"
        connector.session.headers.update({"Authorization": "Bearer t"})

        query_resp = MagicMock()
        query_resp.raise_for_status = MagicMock()
        query_resp.json.return_value = {"resources": ["a" * 32, "b" * 32]}

        entity_resp = MagicMock()
        entity_resp.raise_for_status = MagicMock()
        entity_resp.json.return_value = {
            "resources": [
                {"device_id": "a" * 32, "hostname": "h1"},
                {"device_id": "b" * 32, "hostname": "h2"},
            ]
        }

        def request_side_effect(method, url, **kwargs):
            if "queries/devices/v1" in url:
                return query_resp
            if "entities/devices/v1" in url:
                params = kwargs.get("params")
                self.assertIsInstance(params, list)
                id_keys = [k for k, _ in params if k == "ids"]
                self.assertEqual(len(id_keys), 2)
                return entity_resp
            raise AssertionError(f"unexpected url {url}")

        connector.session = MagicMock()
        connector.session.request.side_effect = request_side_effect

        devices = connector.list_all_devices()
        self.assertEqual(len(devices), 2)


class CrowdStrikeVerifyHostsTests(TestCase):
    def test_verify_hosts_read_200(self):
        c = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        c.authenticated = True
        c.access_token = "t"
        c.session.headers.update({"Authorization": "Bearer t"})
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"resources": [], "meta": {}}
        c.session = MagicMock()
        c.session.get.return_value = mock_resp
        ok, err = c.verify_hosts_read_access()
        self.assertTrue(ok)
        self.assertIsNone(err)
        c.session.get.assert_called_once()
        self.assertIn("devices/queries/devices/v1", c.session.get.call_args[0][0])

    def test_verify_hosts_read_403(self):
        c = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        c.authenticated = True
        c.session.headers.update({"Authorization": "Bearer t"})
        mock_resp = MagicMock()
        mock_resp.status_code = 403
        mock_resp.json.return_value = {"errors": [{"message": "access denied"}]}
        c.session = MagicMock()
        c.session.get.return_value = mock_resp
        ok, err = c.verify_hosts_read_access()
        self.assertFalse(ok)
        self.assertIn("403", err or "")
        self.assertIn("Hosts — Read", err or "")


class CrowdStrikeConnectorHttpTests(TestCase):
    def test_make_request_accepts_absolute_url(self):
        from .edr_connectors.base import EDRConnectorBase

        class T(EDRConnectorBase):
            def authenticate(self):
                return True

            def get_system_info(self, _):
                return {}

        c = T("https://api.example.com", {})
        c.session = MagicMock()
        c.session.request.return_value = MagicMock()
        c.session.request.return_value.raise_for_status = MagicMock()
        c._make_request("GET", "https://other.example.com/path")
        c.session.request.assert_called_once()
        args, kwargs = c.session.request.call_args
        self.assertEqual(args[1], "https://other.example.com/path")

    def test_make_request_joins_relative_path(self):
        from .edr_connectors.base import EDRConnectorBase

        class T(EDRConnectorBase):
            def authenticate(self):
                return True

            def get_system_info(self, _):
                return {}

        c = T("https://api.example.com", {})
        c.session = MagicMock()
        c.session.request.return_value = MagicMock()
        c.session.request.return_value.raise_for_status = MagicMock()
        c._make_request("GET", "devices/queries/devices/v1")
        url = c.session.request.call_args[0][1]
        self.assertEqual(url, "https://api.example.com/devices/queries/devices/v1")


class CaseFalconApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="falcontest", password="pass12345")
        self.client = APIClient()
        self.organization = Organization.objects.create(name="TestCase", folder_path="TestCase")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.organization
        profile.save(update_fields=["organization"])

    def test_get_requires_auth(self):
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/"
        )
        self.assertEqual(res.status_code, 401)

    def test_get_not_configured(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/"
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json().get("configured"), False)

    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_post_test_does_not_persist_credentials(self, _mock_auth, _mock_verify):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/test/",
            {
                "api_base_url": "https://api.crowdstrike.com",
                "client_id": "clientid1234567890",
                "client_secret": "supersecret",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body.get("ok"))
        self.assertTrue(body.get("hosts_read"))
        self.assertEqual(
            OrganizationFalconIntegration.objects.filter(organization=self.organization).count(), 0
        )

    @patch("processor.views_falcon.refresh_and_store_capabilities")
    @patch("processor.tasks.sync_falcon_hosts_for_case.delay")
    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_put_creates_integration(
        self, _mock_auth, _mock_verify, mock_sync_delay, _mock_capabilities
    ):
        self.client.force_authenticate(user=self.user)
        res = self.client.put(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/",
            {
                "api_base_url": "https://api.crowdstrike.com",
                "client_id": "clientid1234567890",
                "client_secret": "supersecret",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        data = res.json()
        self.assertTrue(data.get("configured"))
        self.assertTrue(data.get("host_sync_queued"))
        self.assertIn("client_id_masked", data)
        self.assertTrue((data.get("verification") or {}).get("hosts_read"))
        self.assertEqual(
            OrganizationFalconIntegration.objects.filter(organization=self.organization).count(), 1
        )
        mock_sync_delay.assert_called_once_with(self.organization.id)

    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_test_credentials_requires_secret_when_saved_base_url_changes(
        self, mock_auth, _mock_verify
    ):
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("stored-secret"),
        )
        self.client.force_authenticate(user=self.user)

        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/test/",
            {
                "api_base_url": "https://api.us-2.crowdstrike.com",
                "client_id": "cid",
            },
            format="json",
        )

        self.assertEqual(res.status_code, 400)
        self.assertIn("client_secret is required", res.json().get("error", ""))
        mock_auth.assert_not_called()

    @patch("processor.views_falcon.refresh_and_store_capabilities")
    @patch("processor.tasks.sync_falcon_hosts_for_case.delay")
    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_patch_requires_secret_when_saved_client_id_changes(
        self, mock_auth, _mock_verify, mock_sync_delay, _mock_capabilities
    ):
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("stored-secret"),
        )
        self.user.is_staff = True
        self.user.save(update_fields=["is_staff"])
        self.client.force_authenticate(user=self.user)

        res = self.client.patch(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/",
            {"client_id": "other-cid"},
            format="json",
        )

        self.assertEqual(res.status_code, 400)
        self.assertIn("client_secret is required", res.json().get("error", ""))
        mock_auth.assert_not_called()
        mock_sync_delay.assert_not_called()

    @patch(
        "processor.crowdstrike_sync.sync_falcon_hosts",
        return_value={"created": 0, "updated": 1, "total": 1},
    )
    def test_sync_falcon_hosts_for_case_task_runs_sync(self, mock_sync):
        from .tasks import sync_falcon_hosts_for_case

        integration = OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        sync_falcon_hosts_for_case(self.organization.id)
        mock_sync.assert_called_once()
        args, _kwargs = mock_sync.call_args
        self.assertEqual(args[0].id, self.organization.id)
        integration.refresh_from_db()
        self.assertIsNotNone(integration.last_sync_at)
        self.assertEqual(integration.last_error, "")

    @patch("processor.crowdstrike_sync.sync_falcon_hosts", side_effect=RuntimeError("sync boom"))
    def test_sync_falcon_hosts_for_case_task_records_error(self, _mock_sync):
        from .tasks import sync_falcon_hosts_for_case

        integration = OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        sync_falcon_hosts_for_case(self.organization.id)
        integration.refresh_from_db()
        self.assertIn("sync boom", integration.last_error)

    @patch.object(
        CrowdStrikeConnector,
        "verify_hosts_read_access",
        return_value=(False, "Hosts API denied"),
    )
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_put_fails_when_hosts_api_denied(self, _mock_auth, _mock_verify):
        self.client.force_authenticate(user=self.user)
        res = self.client.put(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/",
            {
                "api_base_url": "https://api.crowdstrike.com",
                "client_id": "clientid1234567890",
                "client_secret": "supersecret",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Hosts API denied", res.json().get("error", ""))
        self.assertEqual(
            OrganizationFalconIntegration.objects.filter(organization=self.organization).count(), 0
        )

    @patch("processor.views_falcon.refresh_and_store_capabilities")
    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_post_verify_with_saved_credentials(self, _mock_auth, _mock_verify, _mock_capabilities):
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/verify/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body.get("ok"))
        self.assertTrue(body.get("hosts_read"))

    @patch("processor.crowdstrike_sync.CrowdStrikeConnector")
    def test_sync_creates_system(self, mock_connector_cls):
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        device = {
            "device_id": "a" * 32,
            "hostname": "HOST-A",
            "platform_name": "Windows",
            "os_version": "10",
            "os_product_name": "Windows 10 Pro",
            "domain": "corp.example",
            "local_ip": "10.0.0.1",
            "last_seen": "2024-01-01T00:00:00Z",
            "status": "normal",
        }
        real = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "x", "client_secret": "y"},
        )
        instance = mock_connector_cls.return_value
        instance.authenticate.return_value = True
        instance.list_all_devices.return_value = [device]
        instance.get_online_states.return_value = {"a" * 32: "online"}
        instance.device_to_standard_info.side_effect = lambda d: real.device_to_standard_info(d)

        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/sync/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        stats = res.json()
        self.assertEqual(stats.get("created"), 1)
        self.assertEqual(stats.get("total"), 1)
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 1)
        sys = System.objects.get(organization=self.organization)
        meta = sys.system_metadata or {}
        self.assertEqual(meta.get("edr_system_id"), "a" * 32)
        self.assertEqual(meta.get("edr_online_state"), "online")
        self.assertEqual(meta.get("edr_status"), "Online")
        self.assertEqual(meta.get("edr_sensor_status"), "normal")
        self.assertEqual(sys.status, "Online")

    @patch("processor.crowdstrike_sync.CrowdStrikeConnector")
    def test_sync_maps_offline_connectivity(self, mock_connector_cls):
        OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        did = "b" * 32
        device = {
            "device_id": did,
            "hostname": "OFF-HOST",
            "platform_name": "Windows",
            "os_version": "10",
            "os_product_name": "Windows 10 Pro",
            "domain": "corp.example",
            "local_ip": "10.0.0.2",
            "last_seen": "2024-01-01T00:00:00Z",
            "status": "normal",
        }
        real = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "x", "client_secret": "y"},
        )
        instance = mock_connector_cls.return_value
        instance.authenticate.return_value = True
        instance.list_all_devices.return_value = [device]
        instance.get_online_states.return_value = {did: "offline"}
        instance.device_to_standard_info.side_effect = lambda d: real.device_to_standard_info(d)

        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/sync/",
            {},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        sys = System.objects.get(organization=self.organization)
        meta = sys.system_metadata or {}
        self.assertEqual(meta.get("edr_online_state"), "offline")
        self.assertEqual(meta.get("edr_status"), "Offline")
        self.assertEqual(sys.status, "Offline")


class CrowdStrikeProbeTests(TestCase):
    def test_classify_probe_status(self):
        self.assertEqual(CrowdStrikeConnector._classify_probe_status(200), "granted")
        self.assertEqual(CrowdStrikeConnector._classify_probe_status(400), "granted")
        self.assertEqual(CrowdStrikeConnector._classify_probe_status(403), "denied")
        self.assertEqual(CrowdStrikeConnector._classify_probe_status(0), "unknown")

    @patch.object(CrowdStrikeConnector, "_probe_request")
    @patch.object(CrowdStrikeConnector, "authenticate", return_value=True)
    def test_probe_integration_capabilities_hosts_granted(self, _auth, mock_probe):
        def side_effect(method, path, **kwargs):
            if "devices/queries/devices" in path:
                return 200, None
            if "devices-actions" in path:
                return 403, "denied"
            if "real-time-response/queries/sessions" in path:
                return 200, None
            if "batch-init-session" in path:
                return 400, None
            if "alerts/queries" in path:
                return 403, None
            if "incidents/queries" in path:
                return 403, None
            return 404, None

        mock_probe.side_effect = side_effect
        connector = CrowdStrikeConnector(
            "https://api.crowdstrike.com",
            {"client_id": "a", "client_secret": "b"},
        )
        result = connector.probe_integration_capabilities()
        self.assertTrue(result["oauth_ok"])
        hosts = next(p for p in result["permissions"] if p["scope"] == "hosts")
        self.assertEqual(hosts["read"], "granted")
        host_cap = next(c for c in result["capabilities"] if c["id"] == "host_inventory")
        self.assertTrue(host_cap["available"])


class FalconCapabilitiesApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="captest", password="pass12345")
        self.client = APIClient()
        self.organization = Organization.objects.create(name="CapCase", folder_path="CapCase")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.organization
        profile.save(update_fields=["organization"])
        self.integration = OrganizationFalconIntegration.objects.create(
            organization=self.organization,
            api_base_url="https://api.crowdstrike.com",
            client_id="clientid1234567890",
            client_secret_encrypted=encrypt_secret("sec"),
            capabilities_snapshot={
                "oauth_ok": True,
                "permissions": [],
                "capabilities": [],
                "limitations": [],
            },
        )

    def test_capabilities_requires_auth(self):
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/capabilities/"
        )
        self.assertEqual(res.status_code, 401)

    def test_capabilities_not_configured(self):
        self.integration.delete()
        self.client.force_authenticate(user=self.user)
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/capabilities/"
        )
        self.assertEqual(res.status_code, 400)

    @patch("processor.views_falcon.refresh_and_store_capabilities")
    def test_capabilities_refresh(self, mock_refresh):
        mock_refresh.return_value = {
            "oauth_ok": True,
            "permissions": [],
            "capabilities": [],
            "limitations": [],
            "cached": False,
        }
        self.client.force_authenticate(user=self.user)
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/capabilities/?refresh=1"
        )
        self.assertEqual(res.status_code, 200)
        mock_refresh.assert_called_once()
        self.assertTrue(res.json().get("configured"))

    def test_capabilities_returns_cached_snapshot(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/capabilities/"
        )
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertTrue(body.get("cached"))
        self.assertTrue(body.get("oauth_ok"))
