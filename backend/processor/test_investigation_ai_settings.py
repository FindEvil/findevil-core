"""Platform-managed Investigation AI settings (no BYOK)."""

from __future__ import annotations

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.providers.config import resolve_platform_llm
from enterprise.investigation_assistant.telemetry import record_token_usage
from processor.models import InvestigationAiTokenUsage, Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    LLM_ENVIRONMENT="local",
    INVESTIGATION_AI_API_KEY="",
    INVESTIGATION_AI_MODEL="",
)
class InvestigationAiOrgSettingsTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org AI", folder_path="Org_AI")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user = make_tenant("ai_settings_user", self.org)
        self.user_b = make_tenant("ai_settings_b", self.org_b)
        self.client = APIClient()
        self.base = f"/api/organizations/{self.org.id}/investigation-assistant/settings"

    def test_get_platform_status_no_secrets(self):
        self.client.force_authenticate(user=self.user)
        resp = self.client.get(f"{self.base}/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["credential_source"], "platform")
        self.assertEqual(data["llm_environment"], "local")
        self.assertEqual(data["model"], "llama3.1")
        self.assertIn("11434", data["base_url"])
        self.assertFalse(data["byok_supported"])
        self.assertNotIn("api_key", data)

    def test_byok_rejected(self):
        self.client.force_authenticate(user=self.user)
        resp = self.client.put(
            f"{self.base}/",
            {"enabled": True, "api_key": "sk-secret", "provider": "chat_completions"},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "byok_disabled")

    def test_enable_org_only(self):
        self.client.force_authenticate(user=self.user)
        resp = self.client.patch(f"{self.base}/", {"enabled": True}, format="json")
        self.assertEqual(resp.status_code, 200)
        self.org.refresh_from_db()
        self.assertTrue(self.org.investigation_ai_enabled)

    @override_settings(INVESTIGATION_MALWARE_ANALYSIS_ENABLED=True)
    def test_enable_malware_analysis_via_gui(self):
        self.client.force_authenticate(user=self.user)
        self.client.patch(f"{self.base}/", {"enabled": True}, format="json")
        resp = self.client.patch(f"{self.base}/", {"malware_analysis_enabled": True}, format="json")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["malware_analysis_organization_enabled"])
        self.assertTrue(data["malware_analysis_enabled"])
        self.org.refresh_from_db()
        self.assertTrue(self.org.investigation_malware_analysis_enabled)

    def test_malware_requires_investigation_ai(self):
        self.client.force_authenticate(user=self.user)
        self.org.investigation_ai_enabled = False
        self.org.save(update_fields=["investigation_ai_enabled"])
        resp = self.client.patch(f"{self.base}/", {"malware_analysis_enabled": True}, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "validation_error")

    def test_cross_org_forbidden(self):
        self.client.force_authenticate(user=self.user_b)
        resp = self.client.get(f"{self.base}/")
        self.assertEqual(resp.status_code, 403)

    def test_test_endpoint_gone(self):
        self.client.force_authenticate(user=self.user)
        resp = self.client.post(f"{self.base}/test/", {}, format="json")
        self.assertEqual(resp.status_code, 410)


@override_settings(LLM_ENVIRONMENT="local")
class PlatformLlmConfigTests(TestCase):
    def test_local_ollama_defaults(self):
        cfg = resolve_platform_llm()
        self.assertEqual(cfg.environment, "local")
        self.assertEqual(cfg.provider, "chat_completions")
        self.assertEqual(cfg.api_key, "ollama")
        self.assertEqual(cfg.model, "llama3.1")
        self.assertTrue(cfg.base_url.endswith("/v1") or "11434" in cfg.base_url)


class TokenTelemetryTests(TestCase):
    def test_record_token_usage_persists(self):
        org = Organization.objects.create(name="Tok", folder_path="Tok")
        record_token_usage(
            prompt_tokens=100,
            completion_tokens=40,
            phase="investigation_copilot_answer",
            model="llama3.1",
            provider="chat_completions",
            environment="local",
            organization_id=org.id,
            conversation_id="conv-1",
            host_or_endpoint="http://localhost:11434/v1",
        )
        row = InvestigationAiTokenUsage.objects.get(conversation_id="conv-1")
        self.assertEqual(row.total_tokens, 140)
        self.assertEqual(row.phase, "investigation_copilot_answer")
