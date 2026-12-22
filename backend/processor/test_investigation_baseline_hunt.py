"""Parent triage always runs a baseline persistence / 4104 / ransomware hunt."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.providers.base import LLMResponse
from enterprise.investigation_assistant.tools.mocks import (
    mock_execute_tool as _real_mock_execute_tool,
)
from processor.models import (
    InvestigationTriageJob,
    InvestigationTriageTraceEvent,
    Organization,
    System,
)
from processor.test_tenant_permissions import make_tenant


class MockProvider:
    def __init__(self, responses: list[LLMResponse]):
        self._responses = list(responses)

    def chat(self, *, messages, tools, max_tokens):
        if not self._responses:
            return LLMResponse(content="Done for contoso.", finish_reason="stop")
        return self._responses.pop(0)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
    INVESTIGATION_AI_MOCK_TOOLS=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    CELERY_TASK_ALWAYS_EAGER=True,
    CELERY_TASK_EAGER_PROPAGATES=True,
)
class BaselineEvidenceHuntTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.user = make_tenant("baseline_alice", self.org)
        self.system = System.objects.create(
            organization=self.org, name="WS-01", folder_path="WS-01", hostname="WS-01"
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_parent_triage_searches_evtx_even_when_model_stops_immediately(
        self, _inf, mock_prov, mock_budgets
    ):
        mock_budgets.return_value = {
            "max_steps": 40,
            "max_wall_clock_seconds": 300,
            "max_model_tokens_in": 32000,
            "max_model_tokens_out": 8000,
            "max_tool_result_bytes": 65536,
            "max_docs_fetched": 100,
            "max_propose_lead_per_job": 10,
        }
        mock_prov.return_value = MockProvider(
            [LLMResponse(content="Looks like a benign RMM install on WS-01.", finish_reason="stop")]
        )
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-assistant/triage-jobs/",
            {
                "trigger": "manual",
                "context": {"module": "detections", "system_ids": [self.system.id]},
            },
            format="json",
            HTTP_IDEMPOTENCY_KEY="idem-baseline-hunt-001",
        )
        self.assertEqual(resp.status_code, 202, resp.content)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        calls = list(
            job.trace_events.filter(
                event_type=InvestigationTriageTraceEvent.EVENT_TOOL_CALL,
                tool_name="search_org",
            )
        )
        self.assertTrue(calls, "baseline hunt must search EVTX before the model can stop")
        blobs = " ".join(str(c.args_summary or "") for c in calls).lower()
        self.assertTrue(
            "baseline_esql_family" in blobs
            or "7045" in blobs
            or "4104_encoded" in blobs
            or "ransomware_tamper" in blobs,
            blobs,
        )
        gap_text = " ".join(
            g.get("description") or "" for g in (job.report.get("coverage_gaps") or [])
        ).lower()
        self.assertNotIn("applicable index evtx was never searched", gap_text)

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.tools.mocks.mock_execute_tool")
    def test_baseline_hits_propose_leads_and_open_case_when_model_skips(
        self, mock_tools, _inf, mock_prov, mock_budgets
    ):
        """7045 + ransom-note-like hits must become proposed leads and a Case even if the model stops."""
        from enterprise.investigation_assistant.tools.executors import ToolExecutionResult
        from processor.models import InvestigationCase, InvestigationLead

        def _tools(name, arguments, ctx):
            if name == "search_org":
                family = ""
                if isinstance(arguments, dict):
                    family = str(arguments.get("baseline_esql_family") or "")
                hits = []
                if family == "persistence_services":
                    hits.append(
                        {
                            "_index": "evtx",
                            "_id": "evtx-7045-ws01",
                            "hostname": "WS-01",
                            "event_code": "7045",
                            "search_blob": "Service installed ContosoSvc",
                        }
                    )
                if family == "ransomware_notes":
                    hits.append(
                        {
                            "_index": "mft",
                            "_id": "mft-decrypt-ws01",
                            "hostname": "WS-01",
                            "search_blob": "C:\\Windows\\SystemTemp\\decrypt.txt",
                        }
                    )
                return ToolExecutionResult(
                    status="ok",
                    payload={"total": len(hits), "hits": hits, "case_name_forced": True},
                    hit_count=len(hits),
                )
            return _real_mock_execute_tool(name, arguments, ctx)

        mock_tools.side_effect = _tools
        mock_budgets.return_value = {
            "max_steps": 40,
            "max_wall_clock_seconds": 300,
            "max_model_tokens_in": 32000,
            "max_model_tokens_out": 8000,
            "max_tool_result_bytes": 65536,
            "max_docs_fetched": 100,
            "max_propose_lead_per_job": 10,
        }
        mock_prov.return_value = MockProvider(
            [
                LLMResponse(
                    content=(
                        "Findings are consistent with previous investigations and do not "
                        "indicate new malicious activity."
                    ),
                    finish_reason="stop",
                )
            ]
        )
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-assistant/triage-jobs/",
            {
                "trigger": "manual",
                "context": {"module": "detections", "system_ids": [self.system.id]},
            },
            format="json",
            HTTP_IDEMPOTENCY_KEY="idem-baseline-package-001",
        )
        self.assertEqual(resp.status_code, 202, resp.content)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        self.assertTrue(job.proposed_lead_ids, "durable baseline hits must propose leads")
        leads = list(InvestigationLead.objects.filter(id__in=job.proposed_lead_ids))
        self.assertTrue(leads)
        self.assertTrue(all(lead.status == InvestigationLead.STATUS_PROPOSED for lead in leads))
        titles = " ".join(lead.title for lead in leads).lower()
        self.assertTrue("7045" in titles or "decrypt" in titles or "ransom" in titles, titles)
        self.assertTrue((job.context or {}).get("packaged_case_id"))
        case = InvestigationCase.objects.get(id=(job.context or {}).get("packaged_case_id"))
        self.assertEqual(case.organization_id, self.org.id)
        self.assertEqual(case.status, InvestigationCase.STATUS_OPEN)
        cite_ids = {str(c.get("id") or "") for c in (case.evidence_citations or [])}
        self.assertTrue(
            "evtx-7045-ws01" in cite_ids or "mft-decrypt-ws01" in cite_ids,
            case.evidence_citations,
        )


class BaselineHitFilterTests(TestCase):
    def test_vendor_7045_and_adobe_run_key_are_dropped_decrypt_note_kept(self):
        from enterprise.investigation_assistant.baseline_evidence_hunt import (
            collect_durable_baseline_groups,
            hit_is_actionable,
        )

        self.assertFalse(
            hit_is_actionable(
                "persistence_services",
                {
                    "search_blob": "Service installed Google Updater Internal Service",
                    "hostname": "WS-02",
                    "event_code": "7045",
                },
            )
        )
        self.assertFalse(
            hit_is_actionable(
                "autoruns_registry",
                {
                    "search_blob": (
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run "
                        r"C:\Program Files\Adobe\Adobe Creative Cloud\ACC\Creative Cloud.exe"
                    ),
                    "hostname": "WS-01",
                },
            )
        )
        self.assertTrue(
            hit_is_actionable(
                "ransomware_notes",
                {
                    "search_blob": r"C:\Windows\SystemTemp\decrypt.txt",
                    "hostname": "WS-01",
                    "_index": "mft",
                    "_id": "mft-1",
                },
            )
        )
        groups = collect_durable_baseline_groups(
            [
                {
                    "name": "search_org",
                    "status": "ok",
                    "baseline_family": "persistence_services",
                    "tool_call_id": "tr_svc",
                    "_result_for_model": {
                        "hits": [
                            {
                                "_index": "evtx",
                                "_id": "evtx-google",
                                "hostname": "WS-02",
                                "event_code": "7045",
                                "search_blob": "Google Updater Internal Service LocalSystem",
                            }
                        ]
                    },
                },
                {
                    "name": "search_org",
                    "status": "ok",
                    "baseline_family": "ransomware_notes",
                    "tool_call_id": "tr_note",
                    "_result_for_model": {
                        "hits": [
                            {
                                "_index": "mft",
                                "_id": "mft-decrypt-ws01",
                                "hostname": "WS-01",
                                "search_blob": r"C:\Windows\SystemTemp\decrypt.txt",
                            }
                        ]
                    },
                },
            ]
        )
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["family"], "ransomware_notes")
        self.assertEqual(groups[0]["doc_ids"], ["mft-decrypt-ws01"])

    def test_commercial_rmm_7045_is_reviewed_not_skipped_or_treated_as_vendor(self):
        from enterprise.investigation_assistant.baseline_evidence_hunt import (
            collect_durable_baseline_groups,
        )

        groups = collect_durable_baseline_groups(
            [
                {
                    "name": "search_org",
                    "status": "ok",
                    "baseline_family": "persistence_services",
                    "tool_call_id": "tr_rmm",
                    "_result_for_model": {
                        "hits": [
                            {
                                "_index": "evtx",
                                "_id": "evtx-screenconnect",
                                "hostname": "WS-01",
                                "event_code": "7045",
                                "search_blob": (
                                    "Service installed ScreenConnect Client "
                                    "(contoso) path=C:\\Program Files\\ScreenConnect"
                                ),
                            }
                        ]
                    },
                }
            ]
        )
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["family"], "rmm_presence")
        self.assertEqual(groups[0]["doc_ids"], ["evtx-screenconnect"])
