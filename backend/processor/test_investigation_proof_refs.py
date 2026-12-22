"""Spec 177 / #184: Proof refs and scored Leads on AI triage writes."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import (
    InvestigationLead,
    InvestigationTriageJob,
    InvestigationTriageTraceEvent,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class ProofRefLeadTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("proof_alice", self.org)
        self.job = InvestigationTriageJob.objects.create(
            id="job_proof_001",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="proof-idem-001",
            playbook_id="ransomware-triage",
            playbook_version="1.0.0",
            context={},
            budgets={},
            usage={},
            progress={},
        )
        self.trace = InvestigationTriageTraceEvent.objects.create(
            id="call_search_001",
            job=self.job,
            seq=1,
            event_type=InvestigationTriageTraceEvent.EVENT_TOOL_RESULT,
            tool_name="search_org",
            status="ok",
            returned_doc_ids=["evtx-doc-1", "evtx-doc-2"],
            result_digest="abc123",
        )
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            triage_job_id=self.job.id,
        )

    def _propose(self, extra: dict | None = None) -> object:
        args = {
            "title": "Ransom-note-like files on WS-01",
            "summary": "Hypothesis: note-like creates before encryption.",
            "citations": [{"type": "document", "id": "evtx-doc-1", "index": "evtx"}],
            "proof_refs": [
                {"tool_call_id": "call_search_001", "doc_ids": ["evtx-doc-1"]},
            ],
            "confidence": "high",
            "confidence_reason": "Two USN creates match note-like names.",
            "hunt_step_id": "ransom-note-like-files",
            "evidence_not_checked": ["amcache"],
        }
        if extra:
            args.update(extra)
        return execute_tool("propose_lead", args, self.ctx)

    def test_ai_triage_lead_without_proof_refs_is_rejected(self):
        result = self._propose({"proof_refs": []})
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "proof_ref_invalid")
        self.assertEqual(result.payload["reason"], "missing")
        self.assertEqual(InvestigationLead.objects.count(), 0)

    def test_fabricated_tool_call_id_is_rejected(self):
        result = self._propose(
            {
                "proof_refs": [
                    {"tool_call_id": "call_never_happened", "doc_ids": ["evtx-doc-1"]},
                ]
            }
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "proof_ref_invalid")
        self.assertEqual(result.payload["reason"], "unknown_tool_call")

    def test_doc_id_not_returned_by_that_call_is_rejected(self):
        result = self._propose(
            {
                "proof_refs": [
                    {"tool_call_id": "call_search_001", "doc_ids": ["other-org-doc"]},
                ]
            }
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "proof_ref_invalid")
        self.assertEqual(result.payload["reason"], "unknown_doc_id")

    def test_ai_triage_lead_requires_confidence_and_stays_proposed(self):
        result = self._propose({"confidence": "maybe"})
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "validation_error")
        good = self._propose()
        self.assertEqual(good.status, "ok")
        lead = InvestigationLead.objects.get(id=good.payload["lead_id"])
        self.assertEqual(lead.status, InvestigationLead.STATUS_PROPOSED)
        self.assertEqual(lead.confidence, "high")
        self.assertEqual(lead.hunt_step_id, "ransom-note-like-files")
        self.assertEqual(lead.evidence_not_checked, ["amcache"])

    def test_unparsable_timestamp_stored_as_null(self):
        result = self._propose({"observed_at": "last Tuesday-ish"})
        self.assertEqual(result.status, "ok")
        lead = InvestigationLead.objects.get(id=result.payload["lead_id"])
        self.assertIsNone(lead.observed_at)

    def test_copilot_lead_may_omit_proof_refs_and_confidence(self):
        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            conversation_id=None,
            triage_job_id=None,
        )
        result = execute_tool(
            "propose_lead",
            {
                "title": "Copilot hypothesis",
                "summary": "Interactive chat does not require Hunt step ids.",
                "citations": [{"type": "system", "id": "1"}],
            },
            ctx,
        )
        self.assertEqual(result.status, "ok")
        lead = InvestigationLead.objects.get(id=result.payload["lead_id"])
        self.assertEqual(lead.status, InvestigationLead.STATUS_PROPOSED)
        self.assertFalse(lead.proof_refs)
        self.assertIsNone(lead.confidence)

    def test_incidental_lead_may_omit_hunt_step_id(self):
        result = self._propose({"hunt_step_id": ""})
        self.assertEqual(result.status, "ok")
        lead = InvestigationLead.objects.get(id=result.payload["lead_id"])
        self.assertIsNone(lead.hunt_step_id)

    def test_unknown_hunt_step_id_is_rejected(self):
        result = self._propose({"hunt_step_id": "not-a-real-step"})
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "validation_error")

    def test_human_create_omits_proof_refs(self):
        from rest_framework.test import APIClient

        client = APIClient()
        client.force_authenticate(user=self.user)
        resp = client.post(
            f"/api/organizations/{self.org.id}/investigation-leads/",
            {
                "title": "Human hypothesis",
                "summary": "Analyst-created lead with citations only.",
                "citations": [
                    {
                        "type": "system",
                        "id": "1",
                        "organization_id": self.org.id,
                    }
                ],
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["status"], "accepted")
        self.assertFalse(resp.json().get("proof_refs"))
