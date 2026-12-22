"""Spec 177 / #180: VirusTotal field allowlist + Investigation AI system check."""

from __future__ import annotations

from unittest.mock import patch

from django.core.checks import Error
from django.test import TestCase, override_settings

from enterprise.investigation_assistant.checks import check_investigation_ai_tools
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.integration_crypto import encrypt_secret
from processor.models import Organization, OrganizationVirusTotalIntegration
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class VirusTotalAllowlistTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.user = make_tenant("vt_allow_alice", self.org)
        self.ctx = ToolContext(organization=self.org, actor_user_id=self.user.id)
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=encrypt_secret("test-vt-key"),
        )

    @patch("processor.virustotal_client.lookup_file_hash")
    def test_model_payload_is_allowlisted_fields_only(self, mock_lookup):
        mock_lookup.return_value = {
            "found": True,
            "sha256": "b" * 64,
            "meaningful_name": "Invoke-WMIExec.ps1",
            "names": ["Invoke-WMIExec.ps1"],
            "detection_ratio": "12/70",
            "malicious": 12,
            "suspicious": 3,
            "permalink": "https://www.virustotal.com/gui/file/" + ("b" * 64),
            "first_seen": "2024-01-02T00:00:00Z",
            "top_engine_labels": ["engine:wmi"],
            "type_description": "PowerShell",
        }
        result = execute_tool(
            "lookup_virustotal_hash",
            {"sha256": "b" * 64},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        allowed = {"positives", "malicious", "first_seen", "permalink"}
        self.assertEqual(set(result.payload.keys()), allowed)
        self.assertEqual(result.payload["malicious"], 12)
        self.assertEqual(result.payload["positives"], 15)
        self.assertEqual(result.payload["first_seen"], "2024-01-02T00:00:00Z")
        self.assertIn("virustotal.com", result.payload["permalink"])
        self.assertNotIn("meaningful_name", result.payload)
        self.assertNotIn("names", result.payload)
        self.assertNotIn("top_engine_labels", result.payload)
        self.assertEqual(result.citation_meta.get("meaningful_name"), "Invoke-WMIExec.ps1")


class InvestigationAiSystemCheckTests(TestCase):
    def test_registered_tools_pass_startup_check(self):
        errors = check_investigation_ai_tools(app_configs=None)
        self.assertEqual(errors, [])

    def test_fails_when_tool_can_write_detection_findings(self):
        fake = {
            "name": "index_ai_finding",
            "writes_detection_findings": True,
            "injects_org_tenant": True,
        }
        with patch(
            "enterprise.investigation_assistant.checks.TOOL_DEFINITIONS",
            [
                {
                    "name": "search_org",
                    "writes_detection_findings": False,
                    "injects_org_tenant": True,
                },
                fake,
            ],
        ):
            errors = check_investigation_ai_tools(app_configs=None)
        self.assertTrue(errors)
        self.assertTrue(any(isinstance(e, Error) and "detection-findings" in e.msg for e in errors))

    def test_fails_when_evidence_search_omits_tenant_inject_flag(self):
        fake = {
            "name": "search_org",
            "writes_detection_findings": False,
            "evidence_search": True,
        }
        with patch(
            "enterprise.investigation_assistant.checks.TOOL_DEFINITIONS",
            [fake],
        ):
            errors = check_investigation_ai_tools(app_configs=None)
        self.assertTrue(errors)
        self.assertTrue(any(isinstance(e, Error) and "tenant" in e.msg.lower() for e in errors))

    def test_fails_when_evidence_search_lacks_tenant_inject(self):
        fake = {
            "name": "search_org",
            "writes_detection_findings": False,
            "injects_org_tenant": False,
            "evidence_search": True,
        }
        with patch(
            "enterprise.investigation_assistant.checks.TOOL_DEFINITIONS",
            [fake],
        ):
            errors = check_investigation_ai_tools(app_configs=None)
        self.assertTrue(errors)
        self.assertTrue(any(isinstance(e, Error) and "tenant" in e.msg.lower() for e in errors))
