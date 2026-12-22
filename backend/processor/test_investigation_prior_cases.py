"""Spec 177 / #185: search_prior_cases hits-only, org-scoped."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.mcp.catalog import list_mcp_tools
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import InvestigationCase, Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class SearchPriorCasesTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam", folder_path="fabrikam", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("prior_alice", self.org_a)
        self.user_b = make_tenant("prior_bob", self.org_b)
        self.ctx_a = ToolContext(
            organization=self.org_a, actor_user_id=self.user_a.id, cases_enabled=True
        )
        cite = {
            "type": "finding",
            "id": "find_1",
            "organization_id": self.org_a.id,
            "label": "WS-01 activity",
        }
        self.case_a = InvestigationCase.objects.create(
            id="case_prior_a",
            organization=self.org_a,
            created_by=self.user_a,
            title="Ransom notes on WS-01",
            summary="contoso host hunt",
            severity="high",
            status=InvestigationCase.STATUS_OPEN,
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            iocs=[
                {
                    "ioc_type": "hostname",
                    "value": "ws-01",
                    "citations": [cite],
                },
                {
                    "ioc_type": "sha256",
                    "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "citations": [cite],
                },
            ],
            identity_refs=[
                {
                    "identity_id": 1,
                    "sid": "S-1-5-21-111-222-333-1001",
                    "label": "contoso\\alice",
                    "citations": [cite],
                }
            ],
        )
        InvestigationCase.objects.create(
            id="case_prior_b",
            organization=self.org_b,
            created_by=self.user_b,
            title="Fabrikam WS-01 case",
            summary="must not leak",
            severity="high",
            status=InvestigationCase.STATUS_OPEN,
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            iocs=[
                {
                    "ioc_type": "hostname",
                    "value": "ws-01",
                    "citations": [
                        {
                            "type": "finding",
                            "id": "find_b",
                            "organization_id": self.org_b.id,
                            "label": "WS-01",
                        }
                    ],
                }
            ],
        )

    def test_returns_hits_only_for_matching_host_hash_sid(self):
        result = execute_tool(
            "search_prior_cases",
            {
                "iocs": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
                "entities": ["WS-01", "S-1-5-21-111-222-333-1001"],
            },
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        hits = result.payload["hits"]
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["case_id"], "case_prior_a")
        self.assertEqual(hit["title"], "Ransom notes on WS-01")
        self.assertEqual(hit["status"], "open")
        matching = hit["matching"]
        self.assertTrue(
            matching.get("host") == "WS-01"
            or matching.get("hash")
            or matching.get("sid") == "S-1-5-21-111-222-333-1001"
        )
        dumped = str(result.payload)
        self.assertNotIn("history", dumped.lower())
        self.assertNotIn("members", dumped.lower())
        self.assertNotIn("identity_refs", dumped)

    def test_org_a_cannot_see_org_b_cases(self):
        result = execute_tool(
            "search_prior_cases",
            {"entities": ["WS-01"]},
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        ids = {h["case_id"] for h in result.payload["hits"]}
        self.assertEqual(ids, {"case_prior_a"})
        self.assertNotIn("case_prior_b", ids)

    def test_includes_closed_cases(self):
        self.case_a.status = InvestigationCase.STATUS_CLOSED
        self.case_a.save(update_fields=["status", "updated_at"])
        result = execute_tool(
            "search_prior_cases",
            {"entities": ["WS-01"]},
            self.ctx_a,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["hits"][0]["status"], "closed")

    def test_describe_capability_documents_the_tool(self):
        result = execute_tool("describe_capability", {"topic": "tools"}, self.ctx_a)
        self.assertEqual(result.status, "ok")
        self.assertIn("search_prior_cases", result.payload["tools"])

    def test_not_on_mcp(self):
        names = {t["name"] for t in list_mcp_tools()}
        self.assertNotIn("search_prior_cases", names)
