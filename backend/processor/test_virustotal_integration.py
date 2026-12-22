"""VirusTotal OSINT org integration + agent hash lookup."""

from __future__ import annotations

import json
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.integration_crypto import decrypt_secret, encrypt_secret
from processor.models import Organization, OrganizationVirusTotalIntegration
from processor.test_tenant_permissions import make_tenant
from processor.virustotal_client import (
    assert_allowed_vt_api_base_url,
    is_commercial_rmm_name,
    lookup_file_hash,
    verify_api_key,
    vt_result_is_known_tooling,
)


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_API_KEY="test-key")
class VirusTotalIntegrationApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.other = Organization.objects.create(
            name="Org Fabrikam", folder_path="fabrikam", investigation_ai_enabled=True
        )
        self.user = make_tenant("vt_user", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    @patch("processor.views_virustotal.verify_api_key", return_value=(True, "ok"))
    def test_put_encrypts_and_get_masks(self, _mock_verify):
        url = f"/api/organizations/{self.org.id}/integrations/virustotal/"
        res = self.client.put(
            url,
            {
                "api_key": "vt-secret-key-abcdef",
                "api_base_url": "https://www.virustotal.com/api/v3",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.data.get("configured"))
        self.assertNotIn("api_key", res.data)
        self.assertNotIn("vt-secret-key", json.dumps(res.data))
        self.assertIn("api_key_masked", res.data)

        row = OrganizationVirusTotalIntegration.objects.get(organization=self.org)
        self.assertEqual(decrypt_secret(row.api_key_encrypted), "vt-secret-key-abcdef")

        get = self.client.get(url)
        self.assertEqual(get.status_code, 200)
        self.assertTrue(get.data.get("configured"))
        self.assertNotIn("api_key", get.data)
        body = json.dumps(get.data)
        self.assertNotIn("vt-secret-key-abcdef", body)

    def test_org_isolation(self):
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=encrypt_secret("org-a-key"),
        )
        other_user = make_tenant("vt_other", self.other)
        other_client = APIClient()
        other_client.force_authenticate(user=other_user)
        res = other_client.get(f"/api/organizations/{self.org.id}/integrations/virustotal/")
        self.assertIn(res.status_code, (403, 404))

    def test_put_rejects_non_virustotal_api_base_url(self):
        url = f"/api/organizations/{self.org.id}/integrations/virustotal/"
        res = self.client.put(
            url,
            {
                "api_key": "vt-secret-key-abcdef",
                "api_base_url": "http://169.254.169.254/latest/meta-data/",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400, res.content)
        self.assertIn("api_base_url", res.data.get("error", "").lower())

    @patch("processor.views_virustotal.verify_api_key", return_value=(True, "ok"))
    def test_non_staff_cannot_replace_existing_integration(self, _mock_verify):
        url = f"/api/organizations/{self.org.id}/integrations/virustotal/"
        self.client.put(
            url,
            {
                "api_key": "vt-legitimate-key",
                "api_base_url": "https://www.virustotal.com/api/v3",
            },
            format="json",
        )
        attacker = make_tenant("vt_attacker", self.org)
        attacker_client = APIClient()
        attacker_client.force_authenticate(user=attacker)
        hijack = attacker_client.put(
            url,
            {
                "api_key": "vt-attacker-key",
                "api_base_url": "https://www.virustotal.com/api/v3",
            },
            format="json",
        )
        self.assertEqual(hijack.status_code, 403, hijack.content)
        row = OrganizationVirusTotalIntegration.objects.get(organization=self.org)
        self.assertEqual(decrypt_secret(row.api_key_encrypted), "vt-legitimate-key")

    def test_non_staff_cannot_delete_existing_integration(self):
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=encrypt_secret("vt-legitimate-key"),
        )
        attacker = make_tenant("vt_deleter", self.org)
        attacker_client = APIClient()
        attacker_client.force_authenticate(user=attacker)
        url = f"/api/organizations/{self.org.id}/integrations/virustotal/"
        res = attacker_client.delete(url)
        self.assertEqual(res.status_code, 403, res.content)
        self.assertTrue(
            OrganizationVirusTotalIntegration.objects.filter(organization=self.org).exists()
        )

    @patch("processor.views_virustotal.verify_api_key", return_value=(True, "ok"))
    def test_staff_can_replace_existing_integration(self, _mock_verify):
        url = f"/api/organizations/{self.org.id}/integrations/virustotal/"
        self.client.put(
            url,
            {
                "api_key": "vt-legitimate-key",
                "api_base_url": "https://www.virustotal.com/api/v3",
            },
            format="json",
        )
        staff = User.objects.create_user(username="vt_staff", password="pass", is_staff=True)
        staff_client = APIClient()
        staff_client.force_authenticate(user=staff)
        res = staff_client.put(
            url,
            {
                "api_key": "vt-staff-rotated-key",
                "api_base_url": "https://www.virustotal.com/api/v3",
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        row = OrganizationVirusTotalIntegration.objects.get(organization=self.org)
        self.assertEqual(decrypt_secret(row.api_key_encrypted), "vt-staff-rotated-key")


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_MOCK_TOOLS=True)
class VirusTotalAgentToolTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.user = make_tenant("vt_tool_user", self.org)
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            cases_enabled=True,
        )

    def test_lookup_fails_closed_without_integration(self):
        result = execute_tool(
            "lookup_virustotal_hash",
            {"sha256": "a" * 64},
            self.ctx,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "virustotal_not_configured")

    @patch("processor.virustotal_client.lookup_file_hash")
    def test_lookup_returns_compact_report(self, mock_lookup):
        mock_lookup.return_value = {
            "found": True,
            "sha256": "b" * 64,
            "meaningful_name": "Invoke-WMIExec.ps1",
            "names": ["Invoke-WMIExec.ps1"],
            "detection_ratio": "12/70",
            "malicious": 12,
            "permalink": "https://www.virustotal.com/gui/file/" + ("b" * 64),
        }
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=encrypt_secret("test-vt-key"),
        )
        result = execute_tool(
            "lookup_virustotal_hash",
            {"sha256": "b" * 64},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload.get("malicious"), 12)
        self.assertEqual(result.payload.get("positives"), 12)
        self.assertIn("permalink", result.payload)
        self.assertNotIn("meaningful_name", result.payload)
        self.assertTrue(vt_result_is_known_tooling(result.citation_meta))


class VirusTotalClientUnitTests(TestCase):
    def test_allowed_api_base_url_accepts_official_host(self):
        base = assert_allowed_vt_api_base_url("https://www.virustotal.com/api/v3")
        self.assertEqual(base, "https://www.virustotal.com/api/v3")

    def test_allowed_api_base_url_rejects_metadata_endpoint(self):
        with self.assertRaises(ValueError):
            assert_allowed_vt_api_base_url("http://169.254.169.254/latest/meta-data")

    def test_known_tooling_heuristic(self):
        self.assertTrue(is_commercial_rmm_name("ScreenConnect.Client.PowerShell.ps1"))
        self.assertFalse(is_commercial_rmm_name("Invoke-WMIExec.ps1"))
        self.assertTrue(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "Invoke-WMIExec.ps1",
                    "names": [],
                    "malicious": 0,
                }
            )
        )
        self.assertFalse(
            vt_result_is_known_tooling(
                {"found": True, "meaningful_name": "readme.txt", "names": [], "malicious": 0}
            )
        )
        # Generic .ps1 on VT must not skip decode — only named offensive tooling.
        self.assertFalse(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "Deploy-App.ps1",
                    "names": ["Deploy-App.ps1"],
                    "malicious": 0,
                }
            )
        )
        # "sharp" must not match inside "PowerShell" (benign RMM 4104 scripts).
        self.assertFalse(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "ScreenConnect.Client.PowerShell.ps1",
                    "names": ["PowerShell-Script.ps1"],
                    "malicious": 12,
                }
            )
        )
        self.assertFalse(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "AnyDesk.msi",
                    "names": ["AnyDesk"],
                    "malicious": 8,
                }
            )
        )
        self.assertTrue(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "SharpHound.exe",
                    "names": [],
                    "malicious": 0,
                }
            )
        )
        self.assertFalse(
            vt_result_is_known_tooling(
                {
                    "found": True,
                    "meaningful_name": "",
                    "names": [],
                    "malicious": 12,
                }
            )
        )

    @patch("processor.virustotal_client._request")
    def test_verify_api_key(self, mock_req):
        mock_req.return_value = (200, {"data": {}}, "")
        ok, _ = verify_api_key("abc")
        self.assertTrue(ok)

    @patch("processor.virustotal_client._request")
    def test_lookup_not_found(self, mock_req):
        mock_req.return_value = (404, {}, "")
        with self.assertRaises(Exception) as ctx:
            lookup_file_hash("k", "a" * 64)
        self.assertEqual(ctx.exception.code, "virustotal_not_found")
