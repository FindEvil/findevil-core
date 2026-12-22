"""Phase 4 MCP: read-only catalog, auth binding, tenant isolation."""

from __future__ import annotations

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.mcp.catalog import list_mcp_tools
from enterprise.investigation_assistant.tools.registry import CASE_WRITE_TOOL_NAMES
from processor.models import InvestigationMcpToolCall, Organization, UserProfile
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class InvestigationMcpTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org A", folder_path="Org_A", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org B", folder_path="Org_B", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("mcp_user_a", self.org_a)
        self.user_b = make_tenant("mcp_user_b", self.org_b)
        self.client = APIClient()

    def _mcp(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-assistant/mcp"

    def _token(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-assistant/mcp-token/"

    def test_ac_p4_003_no_case_write_tools_in_catalog(self):
        """AC-P4-003 / AC-MCP-002: tools/list has no case write tools."""
        tools = list_mcp_tools()
        names = {t["name"] for t in tools}
        self.assertTrue(names)
        for name in CASE_WRITE_TOOL_NAMES:
            self.assertNotIn(name, names)
        for t in tools:
            self.assertTrue(t.get("read_only"))

    def test_ac_p4_001_002_token_bound_and_cross_org_denied(self):
        """AC-P4-001/002: MCP token cannot access other orgs."""
        self.client.force_authenticate(user=self.user_a)
        tok = self.client.post(self._token(self.org_a.id))
        self.assertEqual(tok.status_code, 201)
        token = tok.json()["token"]

        # Org B path with Org A token → 403
        resp = self.client.get(
            self._mcp(self.org_b.id) + "/",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 403)

        # Org A tools/list OK
        resp2 = self.client.get(
            self._mcp(self.org_a.id) + "/",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp2.status_code, 200)
        names = {t["name"] for t in resp2.json()["tools"]}
        self.assertIn("search_org", names)
        self.assertNotIn("create_investigation_case", names)

    def test_mcp_token_rejected_after_org_membership_revoked(self):
        """MCP bearer tokens must not outlive tenant membership changes."""
        self.client.force_authenticate(user=self.user_a)
        token = self.client.post(self._token(self.org_a.id)).json()["token"]

        UserProfile.objects.filter(user=self.user_a).update(organization=self.org_b)

        resp = self.client.get(
            self._mcp(self.org_a.id) + "/",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 401)

    def test_mcp_token_rejected_when_user_inactive(self):
        """MCP bearer tokens must not outlive an active user account."""
        self.client.force_authenticate(user=self.user_a)
        token = self.client.post(self._token(self.org_a.id)).json()["token"]
        self.user_a.is_active = False
        self.user_a.save(update_fields=["is_active"])

        resp = self.client.post(
            self._mcp(self.org_a.id) + "/",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            format="json",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 401)

    def test_forced_case_write_rejected(self):
        self.client.force_authenticate(user=self.user_a)
        token = self.client.post(self._token(self.org_a.id)).json()["token"]
        resp = self.client.post(
            self._mcp(self.org_a.id) + "/",
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "create_investigation_case",
                    "arguments": {
                        "title": "x",
                        "summary": "y",
                        "severity": "low",
                    },
                },
            },
            format="json",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 200)
        result = resp.json()["result"]
        self.assertTrue(result.get("isError"))
        self.assertTrue(
            InvestigationMcpToolCall.objects.filter(
                organization=self.org_a, tool_name="create_investigation_case"
            ).exists()
        )

    def test_flag_off_blocks_mcp(self):
        self.org_a.investigation_ai_enabled = False
        self.org_a.save(update_fields=["investigation_ai_enabled"])
        self.client.force_authenticate(user=self.user_a)
        resp = self.client.post(self._token(self.org_a.id))
        self.assertEqual(resp.status_code, 403)

    def test_mcp_token_rejected_on_regular_api_routes(self):
        """MCP bearer tokens must not authenticate general DRF endpoints."""
        self.client.force_authenticate(user=self.user_a)
        token = self.client.post(self._token(self.org_a.id)).json()["token"]
        self.client.logout()

        resp = self.client.get(
            "/api/organizations/",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertEqual(resp.status_code, 401)
