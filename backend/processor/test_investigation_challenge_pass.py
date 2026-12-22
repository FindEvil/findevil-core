"""Spec 177 / #186 Challenge pass + Coverage gaps; #188 analysis vs executor models."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.providers.base import LLMResponse
from enterprise.investigation_assistant.providers.config import resolve_model_for_role
from processor.models import InvestigationTriageJob, Organization
from processor.test_tenant_permissions import make_tenant


class MockProvider:
    def __init__(self, responses: list[LLMResponse], *, model: str = ""):
        self._responses = list(responses)
        self.model = model
        self.chat_count = 0

    def chat(self, *, messages, tools, max_tokens):
        self.chat_count += 1
        if not self._responses:
            return LLMResponse(content="Triage complete for contoso.", finish_reason="stop")
        return self._responses.pop(0)


def _tight_budgets(**overrides) -> dict:
    budgets = {
        "max_steps": 40,
        "max_wall_clock_seconds": 300,
        "max_model_tokens_in": 32000,
        "max_model_tokens_out": 8000,
        "max_tool_result_bytes": 65536,
        "max_docs_fetched": 100,
        "max_propose_lead_per_job": 10,
    }
    budgets.update(overrides)
    return budgets


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
    INVESTIGATION_AI_MOCK_TOOLS=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    CELERY_TASK_ALWAYS_EAGER=True,
    CELERY_TASK_EAGER_PROPAGATES=True,
)
class ChallengePassTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.user = make_tenant("challenge_alice", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def _create(self, key: str):
        return self.client.post(
            f"/api/organizations/{self.org.id}/investigation-assistant/triage-jobs/",
            {"trigger": "manual", "context": {"module": "detections"}},
            format="json",
            HTTP_IDEMPOTENCY_KEY=key,
        )

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_challenge_pass_runs_when_budget_remains(self, _inf, mock_prov, mock_budgets):
        mock_budgets.return_value = _tight_budgets(max_steps=40)
        provider = MockProvider(
            [LLMResponse(content="Hunt summary for WS-01.", finish_reason="stop")]
        )
        mock_prov.return_value = provider
        resp = self._create("idem-challenge-run-001")
        self.assertEqual(resp.status_code, 202, resp.content)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        self.assertEqual((job.progress or {}).get("challenge_pass"), "completed")
        self.assertGreaterEqual(provider.chat_count, 2)
        findings = job.report.get("top_findings") or []
        for finding in findings:
            self.assertIn(
                finding.get("corroboration_status"),
                ("corroborated", "single_source", "unchallenged"),
            )

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_challenge_pass_skipped_when_budget_exhausted(self, _inf, mock_prov, mock_budgets):
        mock_budgets.return_value = _tight_budgets(max_steps=1)
        mock_prov.return_value = MockProvider(
            [LLMResponse(content="One-step hunt on WS-01.", finish_reason="stop")]
        )
        resp = self._create("idem-challenge-skip-001")
        self.assertEqual(resp.status_code, 202, resp.content)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        self.assertEqual((job.progress or {}).get("challenge_pass"), "skipped_budget")
        gap_text = " ".join(
            g.get("description") or "" for g in (job.report.get("coverage_gaps") or [])
        ).lower()
        self.assertIn("challenge pass", gap_text)
        self.assertIn("skipped", gap_text)

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_coverage_gaps_include_skipped_hunt_steps_and_indices(
        self, _inf, mock_prov, mock_budgets
    ):
        mock_budgets.return_value = _tight_budgets(max_steps=40)
        mock_prov.return_value = MockProvider(
            [LLMResponse(content="No hunt tools used.", finish_reason="stop")]
        )
        from enterprise.investigation_assistant.auto_triage_settings import (
            get_or_create_auto_triage_settings,
        )

        settings = get_or_create_auto_triage_settings(self.org)
        settings.org_playbook_id = "ransomware-triage"
        settings.org_playbook_version = "1.0.0"
        settings.save()
        resp = self._create("idem-challenge-gaps-001")
        self.assertEqual(resp.status_code, 202, resp.content)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        descriptions = [g.get("description") or "" for g in (job.report.get("coverage_gaps") or [])]
        joined = " ".join(descriptions).lower()
        self.assertTrue(any("hunt step" in d.lower() for d in descriptions))
        self.assertIn("never searched", joined)

    def test_attempted_hunt_step_without_lead_is_not_listed_as_skipped(self):
        from enterprise.investigation_assistant.triage_orchestrator import _hunt_coverage_gaps

        job = InvestigationTriageJob.objects.create(
            id="job_gap_attempt_001",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="gap-attempt-001",
            playbook_id="ransomware-triage",
            playbook_version="1.0.0",
            context={},
            budgets={},
            usage={},
            progress={},
        )
        summaries = [
            {
                "name": "search_org",
                "status": "ok",
                "arguments": {
                    "indices": ["evtx", "prefetch"],
                    "query": {"match_phrase": {"search_blob": "vssadmin"}},
                },
                "_result_for_model": {
                    "hits": [{"_id": "evtx-doc-1", "_index": "evtx"}],
                },
                "_citation_meta": {},
            },
            {
                "name": "pivot_entity",
                "status": "ok",
                "arguments": {"entity_type": "host", "entity_id": "WS-01"},
                "_result_for_model": {
                    "indices_searched": ["evtx", "findings", "network", "prefetch"],
                    "sample": [{"_id": "net-1", "_index": "network"}],
                    "counts": {"by_index": {"evtx": 1, "findings": 0}},
                },
                "_citation_meta": {},
            },
        ]
        descriptions = [g.get("description") or "" for g in _hunt_coverage_gaps(job, summaries)]
        self.assertFalse(any("shadow-copy-deletion" in d for d in descriptions))
        self.assertTrue(any("Hunt step" in d and "was skipped" in d for d in descriptions))
        self.assertFalse(any("findings" in d and "never searched" in d for d in descriptions))
        self.assertTrue(any("never cited" in d.lower() for d in descriptions))

    def test_pivot_key_fan_out_counts_as_searching_indices(self):
        from enterprise.investigation_assistant.triage_orchestrator import _hunt_coverage_gaps

        job = InvestigationTriageJob.objects.create(
            id="job_gap_entity_001",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="gap-entity-001",
            playbook_id="ransomware-triage",
            playbook_version="1.0.0",
            context={},
            budgets={},
            usage={},
            progress={},
        )
        summaries = [
            {
                "name": "pivot_entity",
                "status": "ok",
                "arguments": {"entity_type": "host", "entity_id": "WS-01"},
                "_result_for_model": {
                    "indices_searched": ["evtx", "findings", "network", "prefetch"],
                    "sample": [],
                    "counts": {"by_index": {}},
                },
            }
        ]
        joined = " ".join(
            g.get("description") or "" for g in _hunt_coverage_gaps(job, summaries)
        ).lower()
        self.assertNotIn("applicable index evtx was never searched", joined)
        self.assertNotIn("applicable index findings was never searched", joined)
        self.assertIn("usnjrnl", joined)

    def test_malware_decode_child_does_not_flag_parent_index_hints(self):
        from enterprise.investigation_assistant.triage_orchestrator import _hunt_coverage_gaps

        job = InvestigationTriageJob.objects.create(
            id="job_gap_decode_001",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="gap-decode-001",
            playbook_id="platform-malware-stager-hunt",
            playbook_version="1.1.0",
            context={},
            budgets={},
            usage={},
            progress={},
        )
        joined = " ".join(g.get("description") or "" for g in _hunt_coverage_gaps(job, [])).lower()
        self.assertNotIn("applicable index evtx was never searched", joined)
        self.assertNotIn("applicable index network was never searched", joined)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
    INVESTIGATION_AI_MOCK_TOOLS=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    CELERY_TASK_ALWAYS_EAGER=True,
    CELERY_TASK_EAGER_PROPAGATES=True,
)
class OperatorModelRoleTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.user = make_tenant("model_role_alice", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_single_configured_model_serves_both_roles(self):
        with override_settings(
            INVESTIGATION_AI_MODEL="llama3.1",
            INVESTIGATION_AI_ANALYSIS_MODEL="",
            INVESTIGATION_AI_EXECUTOR_MODEL="",
        ):
            self.assertEqual(resolve_model_for_role("analysis"), "llama3.1")
            self.assertEqual(resolve_model_for_role("executor"), "llama3.1")

    def test_analyst_cannot_pick_a_model(self):
        resp = self.client.patch(
            f"/api/organizations/{self.org.id}/investigation-assistant/settings/",
            {"analysis_model": "gpt-secret", "executor_model": "tiny-local"},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "byok_disabled")

    @patch("enterprise.investigation_assistant.flags.effective_triage_budgets")
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @override_settings(
        INVESTIGATION_AI_ANALYSIS_MODEL="frontier-analyst",
        INVESTIGATION_AI_EXECUTOR_MODEL="small-executor",
    )
    def test_two_models_split_executor_loop_and_challenge(self, _inf, mock_prov, mock_budgets):
        mock_budgets.return_value = _tight_budgets(max_steps=40)
        constructed: list[str] = []
        chats: list[str] = []

        def _factory(**kwargs):
            model = kwargs.get("model") or ""
            constructed.append(model)
            provider = MockProvider(
                [LLMResponse(content=f"turn for {model}", finish_reason="stop")],
                model=model,
            )
            orig = provider.chat

            def _chat(**kw):
                chats.append(model)
                return orig(**kw)

            provider.chat = _chat
            return provider

        mock_prov.side_effect = _factory
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-assistant/triage-jobs/",
            {"trigger": "manual", "context": {}},
            format="json",
            HTTP_IDEMPOTENCY_KEY="idem-model-roles-001",
        )
        self.assertEqual(resp.status_code, 202, resp.content)
        self.assertIn("small-executor", constructed)
        self.assertIn("frontier-analyst", constructed)
        self.assertEqual(chats[0], "small-executor")
        self.assertIn("frontier-analyst", chats)
