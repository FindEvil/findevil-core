"""Phase 2 Investigation Leads: REST, propose_lead, state machine, tenant isolation."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.providers.base import LLMResponse, ToolCallRequest
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import (
    InvestigationLead,
    InvestigationTraceEvent,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


class MockProvider:
    def __init__(self, responses: list[LLMResponse]):
        self._responses = list(responses)

    def chat(self, *, messages, tools, max_tokens):
        if not self._responses:
            return LLMResponse(content="done", finish_reason="stop")
        return self._responses.pop(0)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class InvestigationLeadsApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org A", folder_path="Org_A", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org B", folder_path="Org_B", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("lead_user_a", self.org_a)
        self.user_b = make_tenant("lead_user_b", self.org_b)
        self.client = APIClient()

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    def _leads(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-leads"

    def _assistant(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-assistant"

    def test_ac_p2_001_human_create_accepted(self):
        """AC-P2-001: human create → human_created + accepted + citations."""
        self._auth(self.user_a)
        resp = self.client.post(
            f"{self._leads(self.org_a.id)}/",
            {
                "title": "Suspicious PowerShell on WS-01",
                "summary": "Hypothesis: encoded PowerShell may indicate lateral movement.",
                "citations": [
                    {
                        "type": "finding",
                        "id": "find_1",
                        "organization_id": self.org_a.id,
                        "label": "Suspicious PowerShell",
                    },
                    {
                        "type": "system",
                        "id": "42",
                        "organization_id": self.org_a.id,
                        "label": "WS-01",
                    },
                ],
                "search_pivot": {
                    "query": "process.name:powershell AND host.name:WS-01",
                    "indices": ["evtx"],
                },
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["source"], "human_created")
        self.assertEqual(data["status"], "accepted")
        self.assertEqual(data["accepted_by"], self.user_a.id)
        self.assertIsNotNone(data["accepted_at"])
        self.assertEqual(len(data["citations"]), 2)
        self.assertEqual(
            data["search_pivot"]["query"], "process.name:powershell AND host.name:WS-01"
        )
        self.assertTrue(
            InvestigationLead.objects.filter(id=data["id"], organization=self.org_a).exists()
        )

    def test_ac_p2_002_search_pivot_shape(self):
        """AC-P2-002: search_pivot.query is stored for search-triage deep-link."""
        self._auth(self.user_a)
        resp = self.client.post(
            f"{self._leads(self.org_a.id)}/",
            {
                "title": "Pivot check",
                "summary": "Follow process activity on WS-01.",
                "search_pivot": {"query": "host.name:WS-01"},
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["search_pivot"]["query"], "host.name:WS-01")

    @patch("processor.views_detection.ensure_findings_index_and_alias")
    @patch("processor.views_detection.elasticsearch_client_from_settings")
    def test_ac_p2_003_leads_not_in_detection_findings(self, mock_es_factory, _mock_ensure):
        """AC-P2-003: leads are not merged into detection-findings responses."""
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._leads(self.org_a.id)}/",
            {
                "title": "Not a detection",
                "summary": "Hypothesis only.",
            },
            format="json",
        )
        self.assertEqual(create.status_code, 201)
        lead_id = create.json()["id"]

        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {"hits": {"total": {"value": 0}, "hits": []}}
        findings = self.client.get(f"/api/organizations/{self.org_a.id}/detection-findings/")
        self.assertEqual(findings.status_code, 200)
        body = findings.content.decode("utf-8")
        self.assertNotIn(lead_id, body)
        self.assertNotIn("Not a detection", body)
        data = findings.json()
        self.assertEqual(data.get("total", 0), 0)
        self.assertEqual(data.get("findings"), [])

    def test_ac_p2_004_propose_lead_not_auto_accept(self):
        """AC-P2-004: propose_lead → proposed + ai_proposed, never accepted."""
        self._auth(self.user_a)
        conv_resp = self.client.post(
            f"{self._assistant(self.org_a.id)}/conversations/",
            {"title": "Investigate WS-01"},
            format="json",
        )
        self.assertEqual(conv_resp.status_code, 201)
        conv_id = conv_resp.json()["id"]

        provider = MockProvider(
            [
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(
                            id="tc1",
                            name="propose_lead",
                            arguments={
                                "title": "Lateral movement?",
                                "summary": "Check same-host process tree on WS-01.",
                                "citations": [{"type": "finding", "id": "find_1"}],
                                "search_pivot": {"query": "host.name:WS-01"},
                            },
                        )
                    ],
                ),
                LLMResponse(
                    content="Proposed a hypothesis for review.",
                    finish_reason="stop",
                ),
            ]
        )
        with (
            patch(
                "enterprise.investigation_assistant.orchestrator.get_provider_for_organization",
                return_value=provider,
            ),
            patch(
                "enterprise.investigation_assistant.orchestrator.provider_configured",
                return_value=True,
            ),
        ):
            msg = self.client.post(
                f"{self._assistant(self.org_a.id)}/conversations/{conv_id}/messages/",
                {"content": "What should I check next?"},
                format="json",
                HTTP_IDEMPOTENCY_KEY="idem-propose-1",
            )
        self.assertEqual(msg.status_code, 200)
        body = msg.json()
        propose_calls = [t for t in body["tool_calls"] if t["name"] == "propose_lead"]
        self.assertEqual(len(propose_calls), 1)
        self.assertEqual(propose_calls[0]["status"], "ok")
        lead_id = propose_calls[0]["lead_id"]
        lead = InvestigationLead.objects.get(id=lead_id)
        self.assertEqual(lead.status, InvestigationLead.STATUS_PROPOSED)
        self.assertEqual(lead.source, InvestigationLead.SOURCE_AI_PROPOSED)
        self.assertIsNone(lead.accepted_at)
        self.assertEqual(lead.conversation_id, conv_id)

        # AC-P2-009: AI propose appears in conversation tool trace.
        kinds = list(
            InvestigationTraceEvent.objects.filter(conversation_id=conv_id).values_list(
                "kind", flat=True
            )
        )
        self.assertIn(InvestigationTraceEvent.KIND_TOOL_CALL, kinds)
        self.assertIn(InvestigationTraceEvent.KIND_TOOL_RESULT, kinds)
        tool_result = InvestigationTraceEvent.objects.filter(
            conversation_id=conv_id,
            kind=InvestigationTraceEvent.KIND_TOOL_RESULT,
            tool_name="propose_lead",
        ).first()
        self.assertIsNotNone(tool_result)
        self.assertEqual(tool_result.result_meta.get("lead_id"), lead_id)

    def test_ac_p2_005_cross_org_forbidden(self):
        """AC-P2-005: Org A user cannot read/write Org B leads."""
        self._auth(self.user_b)
        create_b = self.client.post(
            f"{self._leads(self.org_b.id)}/",
            {"title": "Org B lead", "summary": "Belongs to Org B."},
            format="json",
        )
        self.assertEqual(create_b.status_code, 201)
        lead_b_id = create_b.json()["id"]

        self._auth(self.user_a)
        get_b = self.client.get(f"{self._leads(self.org_b.id)}/{lead_b_id}/")
        self.assertIn(get_b.status_code, (403, 404))
        if get_b.status_code == 200:
            self.fail("Must not return Org B lead body")

        list_b = self.client.get(f"{self._leads(self.org_b.id)}/")
        self.assertIn(list_b.status_code, (403, 404))

        # Forged path: org A path + org B lead id → 404
        forged = self.client.get(f"{self._leads(self.org_a.id)}/{lead_b_id}/")
        self.assertEqual(forged.status_code, 404)
        self.assertEqual(forged.json()["code"], "not_found")

    def test_ac_p2_006_flags_gate_leads_and_propose(self):
        """AC-P2-006: flag off → 403 investigation_ai_disabled."""
        self.org_a.investigation_ai_enabled = False
        self.org_a.save(update_fields=["investigation_ai_enabled"])
        self._auth(self.user_a)
        resp = self.client.get(f"{self._leads(self.org_a.id)}/")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "investigation_ai_disabled")

        ctx = ToolContext(
            organization=self.org_a,
            conversation_id="conv_x",
            actor_user_id=self.user_a.id,
            leads_enabled=False,
        )
        result = execute_tool(
            "propose_lead",
            {"title": "x", "summary": "y"},
            ctx,
        )
        self.assertEqual(result.error_code, "leads_disabled")

    @override_settings(
        INVESTIGATION_AI_GLOBAL_ENABLED=False,
        DEBUG=False,
        INVESTIGATION_AI_API_KEY="test-key",
    )
    def test_ac_p2_006_global_flag_off(self):
        self._auth(self.user_a)
        resp = self.client.post(
            f"{self._leads(self.org_a.id)}/",
            {"title": "t", "summary": "s"},
            format="json",
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "investigation_ai_disabled")

    def test_ac_p2_007_accept_dismiss_idempotent_and_illegal(self):
        """AC-P2-007: idempotent accept/dismiss; illegal transitions 409."""
        self._auth(self.user_a)
        lead = InvestigationLead.objects.create(
            id="lead_state_1",
            organization=self.org_a,
            title="Proposed hypothesis",
            summary="Check WS-01 process tree.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user_a,
        )

        accept1 = self.client.post(f"{self._leads(self.org_a.id)}/{lead.id}/accept/")
        self.assertEqual(accept1.status_code, 200)
        self.assertEqual(accept1.json()["status"], "accepted")

        accept2 = self.client.post(f"{self._leads(self.org_a.id)}/{lead.id}/accept/")
        self.assertEqual(accept2.status_code, 200)
        self.assertEqual(accept2.json()["status"], "accepted")

        dismiss1 = self.client.post(
            f"{self._leads(self.org_a.id)}/{lead.id}/dismiss/",
            {"dismiss_reason": "Benign admin script"},
            format="json",
        )
        self.assertEqual(dismiss1.status_code, 200)
        self.assertEqual(dismiss1.json()["status"], "dismissed")

        dismiss2 = self.client.post(f"{self._leads(self.org_a.id)}/{lead.id}/dismiss/")
        self.assertEqual(dismiss2.status_code, 200)
        self.assertEqual(dismiss2.json()["status"], "dismissed")

        # Cannot re-accept dismissed
        accept_bad = self.client.post(f"{self._leads(self.org_a.id)}/{lead.id}/accept/")
        self.assertEqual(accept_bad.status_code, 409)
        self.assertEqual(accept_bad.json()["code"], "invalid_state_transition")

        # Cannot patch dismissed
        patch_bad = self.client.patch(
            f"{self._leads(self.org_a.id)}/{lead.id}/",
            {"title": "Nope"},
            format="json",
        )
        self.assertEqual(patch_bad.status_code, 409)
        self.assertEqual(patch_bad.json()["code"], "lead_already_terminal")

    def test_ac_p2_008_registry_only_propose_write_tool(self):
        """AC-P2-008: Phase 1 tools remain; propose_lead is the only lead write tool.

        Phase 4 adds Investigation Case write tools; those are separate from leads.
        """
        self._auth(self.user_a)
        resp = self.client.get(f"{self._assistant(self.org_a.id)}/tools/")
        self.assertEqual(resp.status_code, 200)
        tools = resp.json()["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("search_org", names)
        self.assertIn("propose_lead", names)
        forbidden = {"create_note", "acquire", "rtr", "search_update", "create_detection"}
        self.assertTrue(names.isdisjoint(forbidden))
        write_tools = {t["name"] for t in tools if not t.get("read_only", True)}
        self.assertIn("propose_lead", write_tools)
        # No lead accept/dismiss tools — only propose_lead mutates leads.
        self.assertNotIn("accept_lead", write_tools)
        self.assertNotIn("dismiss_lead", write_tools)

    def test_ac_p2_010_postgres_only_no_es_index(self):
        """AC-P2-010: lead exists in Postgres; propose does not call ES findings index."""
        ctx = ToolContext(
            organization=self.org_a,
            conversation_id=None,
            actor_user_id=self.user_a.id,
            leads_enabled=True,
        )
        with patch(
            "processor.parsers.detection.findings_es.ensure_findings_index_and_alias"
        ) as ensure_idx:
            result = execute_tool(
                "propose_lead",
                {
                    "title": "DB-only lead",
                    "summary": "Stored in application DB only.",
                },
                ctx,
            )
        self.assertEqual(result.status, "ok")
        ensure_idx.assert_not_called()
        self.assertTrue(InvestigationLead.objects.filter(id=result.payload["lead_id"]).exists())
        self.assertEqual(result.payload["status"], "proposed")
        self.assertEqual(result.payload["source"], "ai_proposed")

    def test_list_filters_and_patch(self):
        self._auth(self.user_a)
        InvestigationLead.objects.create(
            id="lead_prop",
            organization=self.org_a,
            title="P",
            summary="s",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user_a,
        )
        InvestigationLead.objects.create(
            id="lead_acc",
            organization=self.org_a,
            title="A",
            summary="s",
            status=InvestigationLead.STATUS_ACCEPTED,
            source=InvestigationLead.SOURCE_HUMAN_CREATED,
            created_by=self.user_a,
            accepted_by=self.user_a,
        )
        listed = self.client.get(
            f"{self._leads(self.org_a.id)}/?status=proposed&source=ai_proposed"
        )
        self.assertEqual(listed.status_code, 200)
        data = listed.json()
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["results"][0]["id"], "lead_prop")

        patched = self.client.patch(
            f"{self._leads(self.org_a.id)}/lead_prop/",
            {"title": "Updated title", "summary": "Updated summary on WS-01"},
            format="json",
        )
        self.assertEqual(patched.status_code, 200)
        self.assertEqual(patched.json()["title"], "Updated title")

    def test_cross_user_lead_access_denied_within_org(self):
        """Non-owner org members cannot read or mutate another analyst's leads."""
        user_a2 = make_tenant("lead_user_a2", self.org_a)
        self._auth(self.user_a)
        victim = InvestigationLead.objects.create(
            id="lead_victim",
            organization=self.org_a,
            title="Victim hypothesis",
            summary="Private analyst notes on WS-01.",
            status=InvestigationLead.STATUS_ACCEPTED,
            source=InvestigationLead.SOURCE_HUMAN_CREATED,
            created_by=self.user_a,
            accepted_by=self.user_a,
        )

        self._auth(user_a2)
        detail = self.client.get(f"{self._leads(self.org_a.id)}/{victim.id}/")
        self.assertEqual(detail.status_code, 403)
        self.assertEqual(detail.json()["code"], "forbidden")

        listed = self.client.get(f"{self._leads(self.org_a.id)}/")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["total"], 0)

        patch_resp = self.client.patch(
            f"{self._leads(self.org_a.id)}/{victim.id}/",
            {"title": "Hijacked"},
            format="json",
        )
        self.assertEqual(patch_resp.status_code, 403)

        dismiss_resp = self.client.post(f"{self._leads(self.org_a.id)}/{victim.id}/dismiss/")
        self.assertEqual(dismiss_resp.status_code, 403)

    def test_cross_user_lead_list_mine_false_forbidden(self):
        """Non-staff org members cannot enumerate other analysts' leads via mine=false."""
        user_a2 = make_tenant("lead_user_a2_mine_false", self.org_a)
        self._auth(self.user_a)
        InvestigationLead.objects.create(
            id="lead_private",
            organization=self.org_a,
            title="Private hypothesis",
            summary="Owner-only analyst notes on WS-01.",
            status=InvestigationLead.STATUS_ACCEPTED,
            source=InvestigationLead.SOURCE_HUMAN_CREATED,
            created_by=self.user_a,
            accepted_by=self.user_a,
        )

        self._auth(user_a2)
        resp = self.client.get(f"{self._leads(self.org_a.id)}/?mine=false")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "forbidden")

    def test_status_leads_enabled(self):
        self._auth(self.user_a)
        resp = self.client.get(f"{self._assistant(self.org_a.id)}/status/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["leads_enabled"])
        self.assertFalse(data["read_only"])
