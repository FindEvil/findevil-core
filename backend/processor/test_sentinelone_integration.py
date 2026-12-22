"""Tests for SentinelOne connect, expiry, preflight, site binding, disconnect."""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from .edr_connectors.sentinelone import (
    FEATURE_ENDPOINTS_VIEW,
    FEATURE_FILE_FETCH,
    FEATURE_REMOTE_OPS_FORENSICS,
    STATUS_AVAILABLE,
    STATUS_LICENSE_LACKS,
    STATUS_ROLE_LACKS,
    SentinelOneConnector,
    strip_registration_tokens,
)
from .integration_crypto import decrypt_secret, encrypt_secret
from .models import Organization, OrganizationSentinelOneIntegration, System, UserProfile
from .sentinelone_capabilities import (
    EXPIRY_EXPIRED,
    EXPIRY_UNKNOWN,
    EXPIRY_WARN_7,
    EXPIRY_WARN_30,
    expiry_status_from_dates,
)

FAKE_TOKEN = "FAKE-S1-TOKEN-0000"
CONSOLE = "https://usea1-contoso.sentinelone.net"
SITE_ID = "9001002003"
FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "synthetic" / "sentinelone"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _json_response(status_code: int, payload, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.json.return_value = payload
    resp.text = json.dumps(payload) if payload is not None else ""
    return resp


class SentinelOneConnectorUnitTests(TestCase):
    def test_strip_registration_token(self):
        raw = _load("sites_control.json")
        cleaned = strip_registration_tokens(raw)
        blob = json.dumps(cleaned)
        self.assertNotIn("FAKE-REGISTRATION-TOKEN-DO-NOT-STORE", blob)
        self.assertNotIn("registrationToken", blob)

    def test_origin_pin_rejects_other_host(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        with self.assertRaises(ValueError):
            c._assert_origin("https://evil.example.com/web/api/v2.1/agents")

    def test_test_connection_user_403_agents_200(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            if url.endswith("/user"):
                return _json_response(403, _load("user_403.json"))
            if "/agents" in url:
                return _json_response(200, _load("agents_page.json"))
            raise AssertionError(url)

        session.request.side_effect = side_effect
        c.session = session
        result = c.test_connection()
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], "connected")
        self.assertEqual(result["via"], "agents")

    def test_test_connection_all_401(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        session.request.return_value = _json_response(401, {"errors": [{"detail": "unauthorized"}]})
        c.session = session
        result = c.test_connection()
        self.assertFalse(result["ok"])
        self.assertEqual(result["detail"], "token invalid or expired")

    def test_token_details_variants(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        session.request.return_value = _json_response(200, _load("api_token_details_200.json"))
        c.session = session
        ok = c.fetch_token_details()
        self.assertTrue(ok["ok"])
        self.assertIsNotNone(ok["token_expires_at"])

        session.request.return_value = _json_response(403, _load("user_403.json"))
        unknown = c.fetch_token_details()
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["status"], "expiry_unknown")

        session.request.return_value = _json_response(500, {"errors": [{"detail": "boom"}]})
        unknown500 = c.fetch_token_details()
        self.assertEqual(unknown500["status"], "expiry_unknown")

        session.request.return_value = _json_response(200, _load("api_token_details_past.json"))
        past = c.fetch_token_details()
        self.assertTrue(past["ok"])
        self.assertLess(past["token_expires_at"], timezone.now())

    def test_retry_429_then_200(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        calls = {"n": 0}

        def side_effect(method, url, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                return _json_response(429, {}, headers={"Retry-After": "0"})
            return _json_response(200, _load("agents_page.json"))

        session.request.side_effect = side_effect
        c.session = session
        with patch("processor.edr_connectors.sentinelone.time.sleep"):
            status, body, _ = c.request("GET", "/web/api/v2.1/agents", params={"limit": 1})
        self.assertEqual(status, 200)
        self.assertEqual(calls["n"], 2)

    def test_list_requests_include_site_ids(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        seen = []

        def side_effect(method, url, **kwargs):
            seen.append((method, url, kwargs.get("params")))
            if "/agents" in url:
                return _json_response(200, _load("agents_page.json"))
            if "/sites/" in url and url.rstrip("/").endswith(SITE_ID):
                return _json_response(
                    200, {"data": _load("sites_control.json")["data"]["sites"][0]}
                )
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "/rbac/roles" in url:
                return _json_response(200, _load("rbac_roles.json"))
            if "/rbac/role/" in url:
                return _json_response(200, _load("rbac_role_with_file_fetch.json"))
            if "forensics" in url:
                return _json_response(403, _load("forensics_403_license.json"))
            if "remote-scripts" in url:
                return _json_response(403, _load("remote_scripts_403_permission.json"))
            if "/dv/events" in url or "cloud-detection" in url or "unifiedalerts" in url:
                return _json_response(403, _load("user_403.json"))
            return _json_response(200, {"data": {}})

        session.request.side_effect = side_effect
        c.session = session
        c.run_preflight()
        agent_calls = [p for m, u, p in seen if "/agents" in u]
        self.assertTrue(agent_calls)
        for params in agent_calls:
            self.assertEqual(str(params.get("siteIds")), SITE_ID)

    def test_preflight_get_only_and_classifications(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            self.assertEqual(method.upper(), "GET")
            if "/sites/" in url and url.rstrip("/").endswith(SITE_ID):
                return _json_response(
                    200, {"data": _load("sites_control.json")["data"]["sites"][0]}
                )
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "/rbac/roles" in url:
                return _json_response(200, _load("rbac_roles.json"))
            if "/rbac/role/" in url:
                return _json_response(200, _load("rbac_role_without_file_fetch.json"))
            if "/agents" in url:
                return _json_response(200, _load("agents_page.json"))
            if "forensics" in url:
                return _json_response(403, _load("forensics_403_license.json"))
            if "remote-scripts" in url:
                return _json_response(403, _load("remote_scripts_403_permission.json"))
            if "/dv/events" in url or "cloud-detection" in url or "unifiedalerts" in url:
                return _json_response(403, _load("user_403.json"))
            return _json_response(200, {"data": {}})

        session.request.side_effect = side_effect
        c.session = session
        result = c.run_preflight()
        self.assertTrue(result["ok"])
        self.assertTrue(all(m == "GET" for m in result["preflight_methods"]))
        by_id = {f["id"]: f for f in result["features"]}
        self.assertEqual(by_id[FEATURE_REMOTE_OPS_FORENSICS]["status"], STATUS_LICENSE_LACKS)
        self.assertEqual(by_id[FEATURE_FILE_FETCH]["status"], STATUS_ROLE_LACKS)
        self.assertEqual(result["tier"], "Control")
        self.assertTrue(result["remote_shell_availability"])

    def test_role_has_any_matching_permission_title(self):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        titles = (
            "File Fetch",
            "Fetch Threat File",
            "Endpoints.fileFetch",
            "fileFetch",
            "Threats.fetchFile",
        )
        # Endpoints File Fetch false, Threats → Fetch Threat File true (#470).
        threat_only = {
            "file fetch": False,
            "fetch threat file": True,
        }
        self.assertTrue(c._role_has(threat_only, titles))
        self.assertFalse(c._role_has({"file fetch": False, "fetch threat file": False}, titles))
        self.assertTrue(c._role_has({"file fetch": True, "fetch threat file": False}, titles))
        self.assertIsNone(c._role_has({}, titles))

    def test_or_perm_true_wins_across_roles(self):
        perms: dict = {}
        SentinelOneConnector._or_perm(perms, "view", False)
        SentinelOneConnector._or_perm(perms, "view", True)
        SentinelOneConnector._or_perm(perms, "view", False)
        self.assertTrue(perms["view"])

    def test_load_role_permissions_or_merge_keeps_child_view_grant(self):
        """Second site role without View must not wipe a prior View grant."""
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()

        def side_effect(method, url, **kwargs):
            if "/rbac/roles" in url and "/rbac/role/" not in url:
                return _json_response(200, _load("rbac_roles_two.json"))
            if url.rstrip("/").endswith("role-contoso-partial-endpoints"):
                return _json_response(200, _load("rbac_role_endpoints_page_false_view_true.json"))
            if "/rbac/role/" in url:
                return _json_response(200, _load("rbac_role_no_endpoints_view.json"))
            raise AssertionError(url)

        session.request.side_effect = side_effect
        c.session = session
        perms = c._load_role_permissions()
        self.assertTrue(perms.get("view"))
        self.assertTrue(perms.get("endpoints.view"))
        # Parent page stayed false on both roles; OR keeps false.
        self.assertFalse(perms.get("endpoints"))
        self.assertTrue(c._role_has(perms, ("View", "View Agents", "Agent View")))

    def _run_preflight_with_mocks(self, *, role_handler, agents_status=200, agents_body=None):
        c = SentinelOneConnector(CONSOLE, {"api_token": FAKE_TOKEN}, site_id=SITE_ID)
        session = MagicMock()
        agent_gets = {"n": 0}
        if agents_body is None:
            agents_body = (
                _load("agents_page.json")
                if agents_status == 200
                else _load("agents_403_permission.json")
            )

        def side_effect(method, url, **kwargs):
            self.assertEqual(method.upper(), "GET")
            if "/sites/" in url and url.rstrip("/").endswith(SITE_ID):
                return _json_response(
                    200, {"data": _load("sites_control.json")["data"]["sites"][0]}
                )
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "/rbac/roles" in url or "/rbac/role/" in url:
                return role_handler(url)
            if "/agents" in url:
                agent_gets["n"] += 1
                return _json_response(agents_status, agents_body)
            if "forensics" in url:
                return _json_response(403, _load("forensics_403_license.json"))
            if "remote-scripts" in url:
                return _json_response(403, _load("remote_scripts_403_permission.json"))
            if "/dv/events" in url or "cloud-detection" in url or "unifiedalerts" in url:
                return _json_response(403, _load("user_403.json"))
            return _json_response(200, {"data": {}})

        session.request.side_effect = side_effect
        c.session = session
        result = c.run_preflight()
        return result, agent_gets["n"]

    def test_endpoints_view_parent_page_false_child_view_true_agents_200(self):
        """Endpoints page value:false + View:true must not false-deny when agents GET 200."""

        def role_handler(url):
            if "/rbac/roles" in url and "/rbac/role/" not in url:
                return _json_response(200, _load("rbac_roles.json"))
            return _json_response(200, _load("rbac_role_endpoints_page_false_view_true.json"))

        result, agent_gets = self._run_preflight_with_mocks(role_handler=role_handler)
        self.assertTrue(result["ok"])
        by_id = {f["id"]: f for f in result["features"]}
        self.assertEqual(by_id[FEATURE_ENDPOINTS_VIEW]["status"], STATUS_AVAILABLE)
        self.assertTrue(by_id[FEATURE_ENDPOINTS_VIEW]["available"])
        self.assertGreaterEqual(agent_gets, 1)
        self.assertNotIn(FAKE_TOKEN, json.dumps(result))

    def test_endpoints_view_multi_role_merge_does_not_false_deny(self):
        """OR-merge across roles: a second role without View must not overwrite a grant."""

        def role_handler(url):
            if "/rbac/roles" in url and "/rbac/role/" not in url:
                return _json_response(200, _load("rbac_roles_two.json"))
            if url.rstrip("/").endswith("role-contoso-partial-endpoints"):
                return _json_response(200, _load("rbac_role_endpoints_page_false_view_true.json"))
            return _json_response(200, _load("rbac_role_no_endpoints_view.json"))

        result, agent_gets = self._run_preflight_with_mocks(role_handler=role_handler)
        by_id = {f["id"]: f for f in result["features"]}
        self.assertEqual(by_id[FEATURE_ENDPOINTS_VIEW]["status"], STATUS_AVAILABLE)
        self.assertGreaterEqual(agent_gets, 1)
        self.assertNotIn(FAKE_TOKEN, json.dumps(result))

    def test_endpoints_view_live_get_wins_over_role_matrix_false(self):
        """Even if the matrix looks denied, agents GET 200 → available (prefer_live)."""

        def role_handler(url):
            if "/rbac/roles" in url and "/rbac/role/" not in url:
                return _json_response(200, _load("rbac_roles.json"))
            return _json_response(200, _load("rbac_role_no_endpoints_view.json"))

        result, agent_gets = self._run_preflight_with_mocks(role_handler=role_handler)
        by_id = {f["id"]: f for f in result["features"]}
        self.assertEqual(by_id[FEATURE_ENDPOINTS_VIEW]["status"], STATUS_AVAILABLE)
        self.assertGreaterEqual(agent_gets, 1)

    def test_endpoints_view_agents_403_names_permission(self):
        def role_handler(url):
            if "/rbac/roles" in url and "/rbac/role/" not in url:
                return _json_response(200, _load("rbac_roles.json"))
            return _json_response(200, _load("rbac_role_no_endpoints_view.json"))

        result, agent_gets = self._run_preflight_with_mocks(
            role_handler=role_handler,
            agents_status=403,
            agents_body=_load("agents_403_permission.json"),
        )
        by_id = {f["id"]: f for f in result["features"]}
        self.assertEqual(by_id[FEATURE_ENDPOINTS_VIEW]["status"], STATUS_ROLE_LACKS)
        reason = by_id[FEATURE_ENDPOINTS_VIEW]["reason"] or ""
        self.assertTrue(
            "Endpoints" in reason or "view agents" in reason.lower(),
            reason,
        )
        self.assertGreaterEqual(agent_gets, 1)
        self.assertNotIn(FAKE_TOKEN, json.dumps(result))


_S1_TEST_KEY = Fernet.generate_key().decode()


@override_settings(INTEGRATION_CREDENTIALS_KEY=_S1_TEST_KEY)
class SentinelOneIntegrationApiTests(TestCase):
    def setUp(self):
        self.organization = Organization.objects.create(name="Contoso", folder_path="org_contoso")
        self.staff = User.objects.create_user(
            username="s1staff", password="pass12345", is_staff=True
        )
        profile, _ = UserProfile.get_or_create_for_user(self.staff)
        profile.organization = self.organization
        profile.save(update_fields=["organization"])
        self.client = APIClient()
        self.client.force_authenticate(user=self.staff)
        self.base = f"/api/organizations/{self.organization.id}/integrations/sentinelone"

    def _mock_live_ok(self, mock_request):
        def side_effect(method, url, **kwargs):
            # Origin pin: every call must hit CONSOLE only.
            self.assertTrue(url.startswith(CONSOLE), url)
            body = kwargs.get("json")
            if body is not None:
                # Token is sent to the vendor but must never appear in our logs.
                pass
            if url.endswith("/user"):
                return _json_response(403, _load("user_403.json"))
            if "/agents" in url:
                params = kwargs.get("params") or {}
                if "siteIds" in params:
                    self.assertEqual(str(params["siteIds"]), SITE_ID)
                return _json_response(200, _load("agents_page.json"))
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "/sites/" in url:
                return _json_response(
                    200, {"data": _load("sites_control.json")["data"]["sites"][0]}
                )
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
            if "/dv/events" in url or "cloud-detection" in url or "unifiedalerts" in url:
                return _json_response(200, {"data": []})
            return _json_response(200, {"data": {}})

        mock_request.side_effect = side_effect

    @patch("processor.edr_connectors.sentinelone.time.sleep")
    @patch("processor.views_sentinelone.refresh_and_store_capabilities")
    @patch("processor.tasks.refresh_sentinelone_capabilities_for_org.delay")
    @patch("processor.tasks.sync_sentinelone_hosts_for_org.delay")
    @patch("requests.Session.request")
    def test_save_token_never_returned_or_logged(
        self, mock_request, _mock_host_delay, _mock_delay, _mock_caps, _sleep
    ):
        self._mock_live_ok(mock_request)
        with self.assertLogs(level=logging.DEBUG) as captured:
            # Force some INFO logs from the connector path.
            logging.getLogger("processor.edr_connectors.sentinelone").setLevel(logging.INFO)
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
        serialized = json.dumps(body)
        self.assertNotIn(FAKE_TOKEN, serialized)
        self.assertTrue(body.get("token_saved"))
        self.assertNotIn("api_token", body)

        # Captured logs must not contain the token (including token-details body).
        joined = "\n".join(captured.output)
        self.assertNotIn(FAKE_TOKEN, joined)

        integration = OrganizationSentinelOneIntegration.objects.get(organization=self.organization)
        plain = decrypt_secret(integration.api_token_encrypted)
        self.assertEqual(plain, FAKE_TOKEN)

        get_res = self.client.get(f"{self.base}/")
        self.assertEqual(get_res.status_code, 200)
        self.assertNotIn(FAKE_TOKEN, json.dumps(get_res.json()))

        test_res = self.client.post(
            f"{self.base}/test/",
            {
                "selection": "console_url",
                "console_url": CONSOLE,
                "site_id": SITE_ID,
                "api_token": FAKE_TOKEN,
            },
            format="json",
        )
        self.assertEqual(test_res.status_code, 200)
        self.assertNotIn(FAKE_TOKEN, json.dumps(test_res.json()))

    @patch("processor.edr_connectors.sentinelone.time.sleep")
    @patch("processor.views_sentinelone.refresh_and_store_capabilities")
    @patch("processor.tasks.refresh_sentinelone_capabilities_for_org.delay")
    @patch("processor.tasks.sync_sentinelone_hosts_for_org.delay")
    @patch("requests.Session.request")
    def test_empty_token_keeps_existing_when_host_site_unchanged(
        self, mock_request, _host_delay, _delay, _caps, _sleep
    ):
        self._mock_live_ok(mock_request)
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            connected_at=timezone.now(),
        )
        res = self.client.put(
            f"{self.base}/",
            {
                "selection": "console_url",
                "console_url": CONSOLE,
                "site_id": SITE_ID,
                "api_token": "",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        integration = OrganizationSentinelOneIntegration.objects.get(organization=self.organization)
        self.assertEqual(decrypt_secret(integration.api_token_encrypted), FAKE_TOKEN)

        # Changing site requires a new token.
        res2 = self.client.put(
            f"{self.base}/",
            {
                "selection": "console_url",
                "console_url": CONSOLE,
                "site_id": "9001002999",
                "api_token": "",
            },
            format="json",
        )
        self.assertEqual(res2.status_code, 400)

    @patch("requests.Session.request")
    def test_registration_token_never_stored(self, mock_request):
        self._mock_live_ok(mock_request)
        with patch("processor.views_sentinelone.refresh_and_store_capabilities"):
            with patch("processor.tasks.refresh_sentinelone_capabilities_for_org.delay"):
                with patch("processor.tasks.sync_sentinelone_hosts_for_org.delay"):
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
        self.assertEqual(res.status_code, 200)
        integration = OrganizationSentinelOneIntegration.objects.get(organization=self.organization)
        blob = json.dumps(
            {
                "snap": integration.capabilities_snapshot,
                "get": self.client.get(f"{self.base}/").json(),
            }
        )
        self.assertNotIn("FAKE-REGISTRATION-TOKEN", blob)
        self.assertNotIn("registrationToken", blob)

    @patch("processor.edr_connectors.sentinelone.time.sleep")
    @patch("requests.Session.request")
    def test_disconnect_erases_secrets_keeps_systems(self, mock_request, _sleep):
        self._mock_live_ok(mock_request)
        System.objects.create(
            organization=self.organization,
            name="WS-01",
            system_metadata={"edr_platform": "SentinelOne"},
        )
        OrganizationSentinelOneIntegration.objects.create(
            organization=self.organization,
            selection="console_url",
            console_url=CONSOLE,
            site_id=SITE_ID,
            api_token_encrypted=encrypt_secret(FAKE_TOKEN),
            token_created_at=timezone.now(),
            token_expires_at=timezone.now() + timedelta(days=60),
            capabilities_snapshot={"features": []},
            connected_at=timezone.now(),
        )
        res = self.client.delete(f"{self.base}/")
        self.assertEqual(res.status_code, 204)
        self.assertFalse(
            OrganizationSentinelOneIntegration.objects.filter(
                organization=self.organization
            ).exists()
        )
        self.assertEqual(System.objects.filter(organization=self.organization).count(), 1)

    def test_expiry_status_helpers(self):
        now = timezone.now()
        self.assertEqual(expiry_status_from_dates(None), EXPIRY_UNKNOWN)
        self.assertEqual(expiry_status_from_dates(now - timedelta(days=1), now=now), EXPIRY_EXPIRED)
        self.assertEqual(expiry_status_from_dates(now + timedelta(days=3), now=now), EXPIRY_WARN_7)
        self.assertEqual(
            expiry_status_from_dates(now + timedelta(days=20), now=now), EXPIRY_WARN_30
        )

    @patch("processor.edr_connectors.sentinelone.time.sleep")
    @patch("requests.Session.request")
    def test_sync_stops_when_expired(self, mock_request, _sleep):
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
        mock_request.assert_not_called()

    @patch("processor.tasks.sync_sentinelone_hosts_for_org.delay")
    def test_sync_now_queues_host_inventory(self, mock_delay):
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

    @patch("requests.Session.request")
    def test_custom_origin_pin(self, mock_request):
        custom = "https://s1.proxy.contoso.example"
        calls = []

        def side_effect(method, url, **kwargs):
            calls.append(url)
            self.assertTrue(url.startswith(custom), url)
            if url.endswith("/user"):
                return _json_response(403, _load("user_403.json"))
            if "/agents" in url:
                return _json_response(200, _load("agents_page.json"))
            if url.rstrip("/").endswith("/sites"):
                return _json_response(200, _load("sites_control.json"))
            if "api-token-details" in url:
                return _json_response(200, _load("api_token_details_200.json"))
            return _json_response(200, {"data": {}})

        mock_request.side_effect = side_effect
        res = self.client.post(
            f"{self.base}/test/",
            {
                "selection": "custom",
                "console_url": custom,
                "site_id": SITE_ID,
                "api_token": FAKE_TOKEN,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(all(u.startswith(custom) for u in calls))
        self.assertFalse(any(CONSOLE in u for u in calls))
