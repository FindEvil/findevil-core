"""Unit tests for Falcon region catalog, OAuth auto-detect, and migration."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from .edr_connectors.crowdstrike import CrowdStrikeConnector
from .falcon_crypto import encrypt_secret
from .falcon_regions import (
    FALCON_REGION_CUSTOM,
    FALCON_REGION_EU_1,
    FALCON_REGION_URLS,
    FALCON_REGION_US_1,
    FALCON_REGION_US_2,
    FALCON_REGION_US_GOV_1,
    FALCON_REGION_US_GOV_2,
    region_code_from_base_url,
    region_from_cs_header,
    resolve_falcon_base_url,
    validate_custom_falcon_base_url,
)
from .models import Organization, OrganizationFalconIntegration, UserProfile


class FalconRegionCatalogTests(TestCase):
    def test_each_named_region_resolves_to_canonical_url(self):
        expected = {
            FALCON_REGION_US_1: "https://api.crowdstrike.com",
            FALCON_REGION_US_2: "https://api.us-2.crowdstrike.com",
            FALCON_REGION_EU_1: "https://api.eu-1.crowdstrike.com",
            FALCON_REGION_US_GOV_1: "https://api.laggar.gcw.crowdstrike.com",
            FALCON_REGION_US_GOV_2: "https://api.us-gov-2.crowdstrike.mil",
        }
        for code, url in expected.items():
            self.assertEqual(FALCON_REGION_URLS[code], url)
            region, resolved = resolve_falcon_base_url(api_region=code)
            self.assertEqual(region, code)
            self.assertEqual(resolved, url)

    def test_region_code_from_base_url_maps_known_clouds(self):
        self.assertEqual(
            region_code_from_base_url("https://api.us-2.crowdstrike.com/"),
            FALCON_REGION_US_2,
        )
        self.assertEqual(
            region_code_from_base_url("https://api.eu-1.crowdstrike.com"),
            FALCON_REGION_EU_1,
        )
        self.assertEqual(
            region_code_from_base_url("https://api.laggar.gcw.crowdstrike.com"),
            FALCON_REGION_US_GOV_1,
        )
        self.assertEqual(
            region_code_from_base_url("https://api.us-gov-2.crowdstrike.mil"),
            FALCON_REGION_US_GOV_2,
        )
        self.assertEqual(
            region_code_from_base_url("https://api.crowdstrike.com"),
            FALCON_REGION_US_1,
        )

    def test_unknown_url_maps_to_custom(self):
        self.assertEqual(
            region_code_from_base_url("https://api.us-3.crowdstrike.com"),
            FALCON_REGION_CUSTOM,
        )

    def test_custom_url_validation_accepts_https_crowdstrike_host(self):
        self.assertEqual(
            validate_custom_falcon_base_url("https://api.us-3.crowdstrike.com/"),
            "https://api.us-3.crowdstrike.com",
        )
        self.assertEqual(
            validate_custom_falcon_base_url("https://api.example.crowdstrike.mil"),
            "https://api.example.crowdstrike.mil",
        )

    def test_custom_url_validation_rejects_non_https_and_foreign_hosts(self):
        with self.assertRaises(ValueError):
            validate_custom_falcon_base_url("http://api.crowdstrike.com")
        with self.assertRaises(ValueError):
            validate_custom_falcon_base_url("https://evil.example.com")
        with self.assertRaises(ValueError):
            validate_custom_falcon_base_url("https://api.crowdstrike.com/oauth2/token")
        with self.assertRaises(ValueError):
            validate_custom_falcon_base_url("https://user:pass@api.crowdstrike.com")

    def test_resolve_custom_requires_url(self):
        with self.assertRaises(ValueError):
            resolve_falcon_base_url(api_region=FALCON_REGION_CUSTOM)

    def test_cs_region_header_aliases(self):
        self.assertEqual(region_from_cs_header("us-2"), FALCON_REGION_US_2)
        self.assertEqual(region_from_cs_header("US-GOV-1"), FALCON_REGION_US_GOV_1)
        self.assertEqual(region_from_cs_header("gov2"), FALCON_REGION_US_GOV_2)
        self.assertIsNone(region_from_cs_header("mars-9"))


class FalconOAuthRegionAutodetectTests(TestCase):
    def _connector(self, base_url="https://api.crowdstrike.com"):
        return CrowdStrikeConnector(
            base_url,
            {"client_id": "cid-test", "client_secret": "sec-test"},
        )

    def test_oauth_308_redirect_switches_to_us2(self):
        connector = self._connector()
        redirect = MagicMock()
        redirect.status_code = 308
        redirect.headers = {"X-Cs-Region": "us-2"}
        redirect.ok = False

        success = MagicMock()
        success.status_code = 201
        success.ok = True
        success.headers = {"X-Cs-Region": "us-2"}
        success.json.return_value = {"access_token": "tok-us2", "expires_in": 1800}

        connector.session = MagicMock()
        connector.session.post.side_effect = [redirect, success]

        self.assertTrue(connector.authenticate())
        self.assertTrue(connector.region_switched)
        self.assertEqual(connector.detected_region, FALCON_REGION_US_2)
        self.assertEqual(connector.base_url, "https://api.us-2.crowdstrike.com")
        self.assertEqual(connector.access_token, "tok-us2")
        self.assertEqual(connector.session.post.call_count, 2)
        first_url = connector.session.post.call_args_list[0][0][0]
        second_url = connector.session.post.call_args_list[1][0][0]
        self.assertIn("api.crowdstrike.com/oauth2/token", first_url)
        self.assertIn("api.us-2.crowdstrike.com/oauth2/token", second_url)
        self.assertFalse(connector.session.post.call_args_list[0][1].get("allow_redirects", True))

    def test_oauth_error_body_with_region_header_retries_correct_cloud(self):
        connector = self._connector("https://api.crowdstrike.com")
        wrong = MagicMock()
        wrong.status_code = 400
        wrong.ok = False
        wrong.headers = {"X-Cs-Region": "eu-1"}
        wrong.json.return_value = {"errors": [{"message": "wrong cloud"}]}

        success = MagicMock()
        success.status_code = 201
        success.ok = True
        success.headers = {"X-Cs-Region": "eu-1"}
        success.json.return_value = {"access_token": "tok-eu1"}

        connector.session = MagicMock()
        connector.session.post.side_effect = [wrong, success]

        self.assertTrue(connector.authenticate())
        self.assertEqual(connector.base_url, "https://api.eu-1.crowdstrike.com")
        self.assertEqual(connector.detected_region, FALCON_REGION_EU_1)
        self.assertTrue(connector.region_switched)

    def test_oauth_redirect_without_region_header_fails(self):
        connector = self._connector()
        redirect = MagicMock()
        redirect.status_code = 308
        redirect.headers = {}
        redirect.ok = False
        connector.session = MagicMock()
        connector.session.post.return_value = redirect
        self.assertFalse(connector.authenticate())
        self.assertIn("X-Cs-Region", connector.last_auth_error or "")


class FalconRegionMigrationHelperTests(TestCase):
    @staticmethod
    def _load_migration_module():
        import importlib.util
        from pathlib import Path

        path = (
            Path(__file__).resolve().parent / "migrations" / "0075_falcon_integration_api_region.py"
        )
        spec = importlib.util.spec_from_file_location("falcon_region_migration_0075", path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_migration_helper_maps_urls(self):
        migration = self._load_migration_module()
        _region_code_from_base_url = migration._region_code_from_base_url

        self.assertEqual(
            _region_code_from_base_url("https://api.us-2.crowdstrike.com/"),
            "us-2",
        )
        self.assertEqual(
            _region_code_from_base_url("https://api.us-3.crowdstrike.com"),
            "custom",
        )
        self.assertEqual(_region_code_from_base_url(""), "us-1")
        self.assertEqual(
            _region_code_from_base_url("https://api.laggar.gcw.crowdstrike.com"),
            "us-gov-1",
        )
        self.assertEqual(
            _region_code_from_base_url("https://api.us-gov-2.crowdstrike.mil"),
            "us-gov-2",
        )

    def test_backfill_updates_existing_rows(self):
        from django.apps import apps as django_apps

        migration = self._load_migration_module()
        forwards_backfill_api_region = migration.forwards_backfill_api_region

        org_us2 = Organization.objects.create(name="OrgUS2", folder_path="OrgUS2")
        org_custom = Organization.objects.create(name="OrgCustom", folder_path="OrgCustom")

        us2 = OrganizationFalconIntegration.objects.create(
            organization=org_us2,
            api_region=FALCON_REGION_US_1,
            api_base_url="https://api.us-2.crowdstrike.com",
            client_id="cid-us2",
            client_secret_encrypted=encrypt_secret("sec"),
        )
        custom = OrganizationFalconIntegration.objects.create(
            organization=org_custom,
            api_region=FALCON_REGION_US_1,
            api_base_url="https://api.us-3.crowdstrike.com",
            client_id="cid-custom",
            client_secret_encrypted=encrypt_secret("sec"),
        )

        forwards_backfill_api_region(django_apps, schema_editor=None)
        us2.refresh_from_db()
        custom.refresh_from_db()
        self.assertEqual(us2.api_region, FALCON_REGION_US_2)
        self.assertEqual(custom.api_region, FALCON_REGION_CUSTOM)


class FalconRegionApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="regiontest", password="pass12345")
        self.client = APIClient()
        self.organization = Organization.objects.create(name="RegionOrg", folder_path="RegionOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.organization
        profile.save(update_fields=["organization"])

    @patch("processor.views_falcon.refresh_and_store_capabilities")
    @patch("processor.tasks.sync_falcon_hosts_for_case.delay")
    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    def test_put_persists_autodetected_us2_region(self, _mock_verify, _mock_sync, _mock_caps):
        def _auth(self_conn):
            self_conn.authenticated = True
            self_conn.access_token = "tok"
            self_conn.base_url = "https://api.us-2.crowdstrike.com"
            self_conn.detected_region = FALCON_REGION_US_2
            self_conn.region_switched = True
            return True

        self.client.force_authenticate(user=self.user)
        with patch.object(CrowdStrikeConnector, "authenticate", autospec=True, side_effect=_auth):
            res = self.client.put(
                f"/api/organizations/{self.organization.id}/integrations/crowdstrike/",
                {
                    "api_region": "us-1",
                    "client_id": "clientid1234567890",
                    "client_secret": "supersecret",
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertEqual(body.get("api_region"), "us-2")
        self.assertEqual(body.get("api_base_url"), "https://api.us-2.crowdstrike.com")
        self.assertTrue(body.get("region_switched"))
        row = OrganizationFalconIntegration.objects.get(organization=self.organization)
        self.assertEqual(row.api_region, "us-2")
        self.assertEqual(row.api_base_url, "https://api.us-2.crowdstrike.com")

    @patch.object(CrowdStrikeConnector, "verify_hosts_read_access", return_value=(True, None))
    def test_test_endpoint_accepts_region_and_returns_region_fields(self, _mock_verify):
        def _auth(self_conn):
            self_conn.authenticated = True
            self_conn.access_token = "t"
            self_conn.detected_region = FALCON_REGION_US_2
            self_conn.region_switched = False
            self_conn.base_url = "https://api.us-2.crowdstrike.com"
            return True

        self.client.force_authenticate(user=self.user)
        with patch.object(CrowdStrikeConnector, "authenticate", autospec=True, side_effect=_auth):
            res = self.client.post(
                f"/api/organizations/{self.organization.id}/integrations/crowdstrike/test/",
                {
                    "api_region": "us-2",
                    "client_id": "clientid1234567890",
                    "client_secret": "supersecret",
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body.get("ok"))
        self.assertEqual(body.get("api_region"), "us-2")
        self.assertEqual(body.get("api_base_url"), "https://api.us-2.crowdstrike.com")

    def test_custom_region_rejects_non_crowdstrike_host(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            f"/api/organizations/{self.organization.id}/integrations/crowdstrike/test/",
            {
                "api_region": "custom",
                "api_base_url": "https://attacker.example",
                "client_id": "clientid1234567890",
                "client_secret": "supersecret",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("crowdstrike", res.json().get("error", "").lower())
