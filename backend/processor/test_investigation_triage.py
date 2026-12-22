"""Phase 3 Investigation Triage Jobs: REST, Celery loop, quotas, report, security."""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from enterprise.investigation_assistant.providers.base import LLMResponse, ToolCallRequest
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import (
    InvestigationLead,
    InvestigationTriageJob,
    InvestigationTriageTraceEvent,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


class MockProvider:
    def __init__(self, responses: list[LLMResponse]):
        self._responses = list(responses)

    def chat(self, *, messages, tools, max_tokens):
        if not self._responses:
            return LLMResponse(content="Triage complete for contoso.", finish_reason="stop")
        return self._responses.pop(0)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
    INVESTIGATION_AI_MOCK_TOOLS=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    INVESTIGATION_AI_TRIAGE_JOBS_PER_ORG_PER_DAY=5,
    CELERY_TASK_ALWAYS_EAGER=True,
    CELERY_TASK_EAGER_PROPAGATES=True,
)
class InvestigationTriageApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam", folder_path="fabrikam", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("triage_user_a", self.org_a)
        self.user_b = make_tenant("triage_user_b", self.org_b)
        self.client = APIClient()

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    def _jobs(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-assistant/triage-jobs"

    def _status(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-assistant/status/"

    def _create(
        self,
        org_id: int,
        *,
        key: str = "idem-key-00123456",
        body: dict | None = None,
        headers: dict | None = None,
    ):
        hdrs = {"HTTP_IDEMPOTENCY_KEY": key}
        if headers:
            hdrs.update(headers)
        return self.client.post(
            f"{self._jobs(org_id)}/",
            body or {"trigger": "manual", "context": {"module": "detections"}},
            format="json",
            **hdrs,
        )

    def test_triage_celery_task_uses_ai_triage_queue(self):
        from enterprise.investigation_ai import tasks as ai_tasks

        self.assertEqual(ai_tasks.run_investigation_triage_job.queue, "ai-triage")

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p3_001_manual_job_completes_with_report(self, _inf, mock_prov):
        mock_prov.return_value = MockProvider(
            [LLMResponse(content="Summary for WS-01 on contoso.", finish_reason="stop")]
        )
        self._auth(self.user_a)
        resp = self._create(self.org_a.id, key="idem-complete-001")
        self.assertEqual(resp.status_code, 202, resp.content)
        job_id = resp.json()["id"]
        job = InvestigationTriageJob.objects.get(id=job_id)
        # Eager Celery should have run
        job.refresh_from_db()
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        self.assertIsNotNone(job.report)
        self.assertEqual(job.report["job_id"], job_id)
        self.assertIn("summary", job.report)
        self.assertTrue(job.report["citations"] is not None)

        report_resp = self.client.get(f"{self._jobs(self.org_a.id)}/{job_id}/report/")
        self.assertEqual(report_resp.status_code, 200)
        self.assertEqual(report_resp.json()["organization_id"], self.org_a.id)

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_ac_p3_002_idempotency_no_second_enqueue(self, mock_enqueue, _inf):
        self._auth(self.user_a)
        r1 = self._create(self.org_a.id, key="idem-same-key-abc")
        self.assertEqual(r1.status_code, 202)
        self.assertEqual(mock_enqueue.call_count, 1)
        r2 = self._create(self.org_a.id, key="idem-same-key-abc")
        self.assertEqual(r2.status_code, 202)
        self.assertEqual(r1.json()["id"], r2.json()["id"])
        self.assertEqual(mock_enqueue.call_count, 1)

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p3_003_non_allowlisted_tool_rejected(self, _inf, mock_prov):
        mock_prov.return_value = MockProvider(
            [
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(id="c1", name="run_shell", arguments={"cmd": "whoami"})
                    ],
                ),
                LLMResponse(content="Done after reject.", finish_reason="stop"),
            ]
        )
        self._auth(self.user_a)
        resp = self._create(self.org_a.id, key="idem-reject-tool-1")
        self.assertEqual(resp.status_code, 202)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        job.refresh_from_db()
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        trace = self.client.get(f"{self._jobs(self.org_a.id)}/{job.id}/trace/")
        self.assertEqual(trace.status_code, 200)
        events = trace.json()["events"]
        # Root triage does not execute model tool calls. A shell request is ignored.
        self.assertFalse(any(e.get("tool_name") == "run_shell" for e in events))
        self.assertEqual((job.context or {}).get("hit_rankings"), [])

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_ac_p3_004_active_job_conflict(self, mock_enqueue, _inf):
        self._auth(self.user_a)
        r1 = self._create(self.org_a.id, key="idem-active-aaaa")
        self.assertEqual(r1.status_code, 202)
        # Keep job queued (enqueue mocked)
        job = InvestigationTriageJob.objects.get(id=r1.json()["id"])
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_QUEUED)
        r2 = self._create(self.org_a.id, key="idem-active-bbbb")
        self.assertEqual(r2.status_code, 409)
        self.assertEqual(r2.json()["code"], "triage_job_active")

    @override_settings(INVESTIGATION_AI_TRIAGE_JOBS_PER_ORG_PER_DAY=1)
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_ac_p3_005_quota_exceeded(self, mock_enqueue, _inf):
        self._auth(self.user_a)
        r1 = self._create(self.org_a.id, key="idem-quota-1111")
        self.assertEqual(r1.status_code, 202)
        # Terminalize so concurrency doesn't block; quota still counts creates today
        job = InvestigationTriageJob.objects.get(id=r1.json()["id"])
        job.status = InvestigationTriageJob.STATUS_COMPLETED
        job.save(update_fields=["status", "updated_at"])
        r2 = self._create(self.org_a.id, key="idem-quota-2222")
        self.assertEqual(r2.status_code, 429)
        self.assertEqual(r2.json()["code"], "triage_quota_exceeded")

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p3_006_propose_lead_not_auto_accepted(self, _inf, mock_prov):
        mock_prov.return_value = MockProvider(
            [
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(
                            id="c_search",
                            name="search_org",
                            arguments={
                                "indices": ["evtx"],
                                "query": {"match": {"search_blob": "powershell"}},
                            },
                        )
                    ],
                ),
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(
                            id="c1",
                            name="propose_lead",
                            arguments={
                                "title": "Suspicious activity on WS-01",
                                "summary": "Hypothesis for contoso triage.",
                                "citations": [
                                    {
                                        "type": "document",
                                        "id": "mock-evt-1",
                                        "index": "evtx",
                                        "label": "WS-01",
                                    }
                                ],
                                "proof_refs": [
                                    {"tool_call_id": "c_search", "doc_ids": ["mock-evt-1"]},
                                ],
                                "confidence": "med",
                                "confidence_reason": "Mock EVTX hit on WS-01.",
                                "evidence_not_checked": ["amcache"],
                            },
                        )
                    ],
                ),
                LLMResponse(content="Proposed a lead for WS-01.", finish_reason="stop"),
            ]
        )
        self._auth(self.user_a)
        resp = self._create(self.org_a.id, key="idem-propose-lead1")
        self.assertEqual(resp.status_code, 202)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        job.refresh_from_db()
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        self.assertTrue(job.proposed_lead_ids)
        lead = InvestigationLead.objects.get(id=job.proposed_lead_ids[0])
        self.assertEqual(lead.status, InvestigationLead.STATUS_PROPOSED)
        self.assertEqual(lead.source, InvestigationLead.SOURCE_AI_PROPOSED)

    def test_ac_p3_007_flags_off_403(self):
        self.org_a.investigation_ai_enabled = False
        self.org_a.save(update_fields=["investigation_ai_enabled"])
        self._auth(self.user_a)
        with patch(
            "enterprise.investigation_assistant.flags.probe_inference_available",
            return_value=(True, "qwen2.5"),
        ):
            resp = self._create(self.org_a.id, key="idem-flags-off-01")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "investigation_ai_disabled")

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_ac_p3_008_cross_org_forbidden(self, mock_enqueue, _inf):
        self._auth(self.user_a)
        r1 = self._create(self.org_a.id, key="idem-cross-org-aa")
        self.assertEqual(r1.status_code, 202)
        job_id = r1.json()["id"]
        self._auth(self.user_b)
        r2 = self.client.get(f"{self._jobs(self.org_b.id)}/{job_id}/")
        self.assertIn(r2.status_code, (403, 404))
        r3 = self.client.get(f"{self._jobs(self.org_a.id)}/{job_id}/")
        self.assertIn(r3.status_code, (403, 404))

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_ac_p3_009_cancel_idempotent(self, mock_enqueue, _inf):
        self._auth(self.user_a)
        r1 = self._create(self.org_a.id, key="idem-cancel-aaaa")
        job_id = r1.json()["id"]
        c1 = self.client.post(f"{self._jobs(self.org_a.id)}/{job_id}/cancel/")
        self.assertEqual(c1.status_code, 200)
        self.assertEqual(c1.json()["status"], "cancelled")
        c2 = self.client.post(f"{self._jobs(self.org_a.id)}/{job_id}/cancel/")
        self.assertEqual(c2.status_code, 200)
        self.assertEqual(c2.json()["status"], "cancelled")

        # completed cannot cancel
        job = InvestigationTriageJob.objects.get(id=job_id)
        job.status = InvestigationTriageJob.STATUS_COMPLETED
        job.save(update_fields=["status"])
        c3 = self.client.post(f"{self._jobs(self.org_a.id)}/{job_id}/cancel/")
        self.assertEqual(c3.status_code, 409)
        self.assertEqual(c3.json()["code"], "invalid_state_transition")

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_cross_user_triage_job_cancel_forbidden(self, mock_enqueue, _inf):
        user_a2 = make_tenant("triage_user_a2", self.org_a)
        self._auth(self.user_a)
        created = self._create(self.org_a.id, key="idem-cross-user-cancel")
        self.assertEqual(created.status_code, 202)
        job_id = created.json()["id"]
        self._auth(user_a2)
        resp = self.client.post(f"{self._jobs(self.org_a.id)}/{job_id}/cancel/")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "triage_job_forbidden")

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_cross_user_triage_job_list_mine_false_forbidden(self, mock_enqueue, _inf):
        user_a2 = make_tenant("triage_user_a2_list", self.org_a)
        self._auth(self.user_a)
        created = self._create(self.org_a.id, key="idem-cross-user-list")
        self.assertEqual(created.status_code, 202)
        self._auth(user_a2)
        resp = self.client.get(f"{self._jobs(self.org_a.id)}/?mine=false")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "triage_job_forbidden")

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_job_service._enqueue_job")
    def test_cross_user_idempotency_replay_forbidden(self, mock_enqueue, _inf):
        """POST idempotency replay must not disclose another analyst's triage job."""
        user_a2 = make_tenant("triage_user_a2_idem", self.org_a)
        self._auth(self.user_a)
        created = self._create(self.org_a.id, key="idem-cross-user-replay")
        self.assertEqual(created.status_code, 202)

        self._auth(user_a2)
        replay = self._create(self.org_a.id, key="idem-cross-user-replay")
        self.assertEqual(replay.status_code, 403)
        self.assertEqual(replay.json()["code"], "triage_job_forbidden")
        self.assertEqual(mock_enqueue.call_count, 1)

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_cancel_not_overwritten_during_report_build(self, _inf, mock_prov):
        from enterprise.investigation_assistant.flags import (
            default_triage_progress,
            empty_triage_usage,
            triage_job_budget_defaults,
        )
        from enterprise.investigation_assistant.triage_orchestrator import (
            _build_report,
            run_triage_job,
        )

        mock_prov.return_value = MockProvider(
            [LLMResponse(content="Summary for contoso.", finish_reason="stop")]
        )
        job = InvestigationTriageJob.objects.create(
            id="job_cancel_race_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="cancel-race-idem-001",
            context={"module": "detections"},
            budgets=triage_job_budget_defaults(),
            usage=empty_triage_usage(),
            progress=default_triage_progress(),
            proposed_lead_ids=[],
        )

        def build_then_cancel(*args, **kwargs):
            InvestigationTriageJob.objects.filter(id=job.id).update(
                cancel_requested=True,
                status=InvestigationTriageJob.STATUS_CANCELLED,
                stop_reason=InvestigationTriageJob.STOP_CANCELLED,
            )
            return _build_report(*args, **kwargs)

        with patch(
            "enterprise.investigation_assistant.triage_orchestrator._build_report",
            side_effect=build_then_cancel,
        ):
            terminal = run_triage_job(job.id, self.org_a.id)

        job.refresh_from_db()
        self.assertEqual(terminal, InvestigationTriageJob.STATUS_CANCELLED)
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_CANCELLED)

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(False, "qwen2.5"),
    )
    def test_ac_p3_010_inference_unavailable_503(self, _inf):
        self._auth(self.user_a)
        resp = self._create(self.org_a.id, key="idem-inference-down")
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.json()["code"], "inference_unavailable")

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p3_011_report_in_postgres_not_es_findings(self, _inf, mock_prov):
        mock_prov.return_value = MockProvider(
            [LLMResponse(content="Report for contoso.", finish_reason="stop")]
        )
        self._auth(self.user_a)
        with patch(
            "processor.parsers.detection.findings_es.ensure_findings_index_and_alias"
        ) as ensure_idx:
            resp = self._create(self.org_a.id, key="idem-no-es-index")
            self.assertEqual(resp.status_code, 202)
            job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
            job.refresh_from_db()
            self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
            self.assertIsNotNone(job.report)
            ensure_idx.assert_not_called()

    def test_ac_p3_012_unsupported_trigger(self):
        self._auth(self.user_a)
        with patch(
            "enterprise.investigation_assistant.flags.probe_inference_available",
            return_value=(True, "qwen2.5"),
        ):
            resp = self._create(
                self.org_a.id,
                key="idem-bad-trigger1",
                body={"trigger": "after_detections"},
            )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "unsupported_trigger")

    def test_ac_p3_013_purge_older_than_90_days(self):
        old = InvestigationTriageJob.objects.create(
            id="job_old_purge_test",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_COMPLETED,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-old-purge-key",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
            report={"job_id": "job_old_purge_test"},
        )
        InvestigationTriageJob.objects.filter(id=old.id).update(
            created_at=timezone.now() - timedelta(days=91)
        )
        call_command("purge_investigation_assistant", "--days", "90")
        self.assertFalse(InvestigationTriageJob.objects.filter(id=old.id).exists())

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_status_exposes_phase3_fields(self, _inf):
        self._auth(self.user_a)
        resp = self.client.get(self._status(self.org_a.id))
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data["triage_jobs_enabled"])
        self.assertTrue(data["inference_available"])
        self.assertEqual(data["inference_model"], "qwen2.5")
        self.assertEqual(data["triage_jobs_remaining_today"], 5)
        self.assertIsNotNone(data["triage_job_budgets"])
        self.assertIsNone(data["active_triage_job_id"])

    def test_propose_lead_budget_rejects_excess(self):
        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            leads_enabled=True,
            max_propose_lead_per_job=0,
            leads_proposed_count=0,
        )
        result = execute_tool(
            "propose_lead",
            {
                "title": "Should reject",
                "summary": "Budget exhausted.",
                "citations": [{"type": "other", "id": "x"}],
            },
            ctx,
        )
        self.assertEqual(result.status, "rejected")
        self.assertEqual(result.error_code, "budget_leads")

    def test_claim_job_with_null_created_by(self):
        """Postgres rejects FOR UPDATE on nullable outer joins; claim must still work."""
        from enterprise.investigation_assistant.triage_orchestrator import claim_job

        job = InvestigationTriageJob.objects.create(
            id="job_null_created_by",
            organization=self.org_a,
            created_by=None,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-null-created-by1",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )
        claimed = claim_job(job.id, self.org_a.id)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed.status, InvestigationTriageJob.STATUS_RUNNING)
        self.assertEqual(claimed.organization_id, self.org_a.id)

    def test_stale_running_job_failed_on_get(self):
        from enterprise.investigation_assistant.triage_orchestrator import (
            maybe_fail_stale_triage_job,
        )

        job = InvestigationTriageJob.objects.create(
            id="job_stale_running",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-stale-running01",
            budgets={"max_wall_clock_seconds": 60},
            usage={"tokens_in": 100, "tokens_out": 10, "steps_used": 3},
            progress={"phase": "model", "message": "Calling investigation model", "steps_used": 3},
            proposed_lead_ids=[],
            # Must exceed max_wall + LLM timeout grace (default timeout 300s + 30).
            started_at=timezone.now() - timedelta(seconds=500),
        )
        updated = maybe_fail_stale_triage_job(job)
        self.assertEqual(updated.status, InvestigationTriageJob.STATUS_FAILED)
        self.assertEqual(updated.stop_reason, InvestigationTriageJob.STOP_BUDGET_TIME)

    @override_settings(INVESTIGATION_AI_TRIAGE_UNLIMITED=True)
    def test_stale_fail_uses_effective_unlimited_budgets(self):
        """GET stale-fail must match worker wall-clock limits (not stale stored SaaS caps)."""
        from enterprise.investigation_assistant.triage_orchestrator import (
            maybe_fail_stale_triage_job,
        )

        job = InvestigationTriageJob.objects.create(
            id="job_stale_unlimited",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-stale-unlimited1",
            budgets={"max_wall_clock_seconds": 60},
            usage={"tokens_in": 100, "tokens_out": 10, "steps_used": 3},
            progress={"phase": "model", "message": "Calling investigation model", "steps_used": 3},
            proposed_lead_ids=[],
            started_at=timezone.now() - timedelta(seconds=500),
        )
        # Fresh updated_at (auto_now on create) — within LLM heartbeat grace → still running.
        InvestigationTriageJob.objects.filter(id=job.id).update(updated_at=timezone.now())
        job.refresh_from_db()
        updated = maybe_fail_stale_triage_job(job)
        self.assertEqual(updated.status, InvestigationTriageJob.STATUS_RUNNING)

    @override_settings(
        INVESTIGATION_AI_TRIAGE_UNLIMITED=True,
        INVESTIGATION_AI_TRIAGE_LLM_TIMEOUT=45,
        INVESTIGATION_AI_MALWARE_DECODE_LLM_TIMEOUT=90,
    )
    def test_stale_fail_on_silent_heartbeat_after_worker_death(self):
        """Celery restart orphans jobs; fail when updated_at goes silent past LLM grace."""
        from enterprise.investigation_assistant.triage_orchestrator import (
            maybe_fail_stale_triage_job,
        )

        job = InvestigationTriageJob.objects.create(
            id="job_stale_heartbeat",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-stale-heartbeat1",
            budgets={"max_wall_clock_seconds": 7200},
            usage={"tokens_in": 0, "tokens_out": 0, "steps_used": 2},
            progress={"phase": "model", "message": "Calling investigation model", "steps_used": 2},
            proposed_lead_ids=[],
            started_at=timezone.now() - timedelta(seconds=200),
        )
        InvestigationTriageJob.objects.filter(id=job.id).update(
            updated_at=timezone.now() - timedelta(seconds=200)
        )
        job.refresh_from_db()
        updated = maybe_fail_stale_triage_job(job)
        self.assertEqual(updated.status, InvestigationTriageJob.STATUS_FAILED)
        self.assertEqual(updated.stop_reason, InvestigationTriageJob.STOP_BUDGET_TIME)
        self.assertIn("no progress", updated.error or "")

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_run_triage_job_does_not_overwrite_failed_status(self, _inf, mock_prov):
        """A GET stale-fail during the worker loop must not be overwritten by completion."""
        from enterprise.investigation_assistant.triage_orchestrator import run_triage_job

        mock_prov.return_value = MockProvider(
            [
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(
                            id="c_evtx",
                            name="search_org",
                            arguments={"indices": ["evtx"], "query": {"match_all": {}}, "size": 1},
                        )
                    ],
                ),
                LLMResponse(content="Triage complete for contoso.", finish_reason="stop"),
            ]
        )
        job = InvestigationTriageJob.objects.create(
            id="job_no_overwrite_failed",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-no-overwrite-fail",
            budgets={"max_wall_clock_seconds": 300},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )
        original_refresh = InvestigationTriageJob.refresh_from_db

        def _mark_failed_before_completion(self, fields=None):
            if fields and "status" in fields:
                InvestigationTriageJob.objects.filter(pk=self.pk).update(
                    status=InvestigationTriageJob.STATUS_FAILED,
                    stop_reason=InvestigationTriageJob.STOP_BUDGET_TIME,
                    error="stale-fail simulated",
                )
            return original_refresh(self, fields=fields)

        with patch.object(
            InvestigationTriageJob, "refresh_from_db", _mark_failed_before_completion
        ):
            status = run_triage_job(job.id, self.org_a.id)
        job.refresh_from_db()
        self.assertEqual(status, InvestigationTriageJob.STATUS_FAILED)
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_FAILED)

    def test_build_report_flags_pass_the_hash_without_decoding(self):
        """Surface NTLM -hash / wmiexec indicators; never require payload decode."""
        from enterprise.investigation_assistant.triage_orchestrator import _build_report

        job = InvestigationTriageJob.objects.create(
            id="job_report_pth_analyze",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-report-pth-01",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=["lead_pth"],
        )
        # Synthetic DFIR-shaped command line (placeholders only).
        script = (
            "invoke-wmiexec -target 10.10.10.11 -domain CONTOSO -user alice "
            "-hash '0123456789abcdef0123456789abcdef' "
            '-command "powershell -exec bypass -e '
            "SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAASQBPAC4AUwB0AHIAZQBhAG0A"
            "UgBlAGEAZABlAHIAKAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABTAHkAcwB0AGUAbQ"
            'AuAEkATwAuAEMAbwBtAHAAcgBlAHMAcwBpAG8AbgAuAEcAegBpAHAAUwB0AHIAZQBhAG0="'
        )
        tool_summaries = [
            {
                "name": "get_document",
                "status": "ok",
                "_result_for_model": {
                    "_index": "evtx",
                    "_id": "doc-pth-1",
                    "_source": {
                        "metadata": {"event_code": "4104"},
                        "unmapped": {"evtx_event_data": {"ScriptBlockText": script}},
                        "search_blob": script,
                    },
                },
                "_citation_meta": {
                    "doc_id": "doc-pth-1",
                    "index": "evtx",
                    "label": "evtx/doc-pth-1",
                },
            }
        ]
        report = _build_report(
            job=job,
            stop_reason=InvestigationTriageJob.STOP_COMPLETED,
            usage={
                "steps_used": 4,
                "wall_clock_seconds": 20,
                "tokens_in": 1000,
                "tokens_out": 200,
                "docs_fetched": 1,
                "leads_proposed": 1,
            },
            proposed_lead_ids=["lead_pth"],
            assistant_content=("Here is a huge dump of ScriptBlockText:\n" + script * 3),
            tool_summaries=tool_summaries,
        )
        self.assertIsNotNone(report)
        assert report is not None
        titles = " ".join(f["title"] for f in report["top_findings"]).lower()
        self.assertTrue("compromised" in titles or "credential" in titles or "hash" in titles)
        self.assertTrue(
            any(
                "lateral" in f["title"].lower() or "remote" in f["title"].lower()
                for f in report["top_findings"]
            )
        )
        self.assertIn("What happened:", report["summary"])
        self.assertIn("Compromised accounts", report["summary"])
        self.assertNotIn("SQBFAFgAKA", report["summary"])
        self.assertTrue(any(f.get("severity_hint") == "critical" for f in report["top_findings"]))

    def test_build_report_strips_extra_citation_fields(self):
        """list_findings citation_meta includes UI fields forbidden by report schema."""
        from enterprise.investigation_assistant.triage_orchestrator import _build_report

        job = InvestigationTriageJob.objects.create(
            id="job_report_cite_sanitize",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-report-cite-01",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=["lead_abc"],
        )
        tool_summaries = [
            {
                "name": "list_findings",
                "status": "ok",
                "_result_for_model": {"total": 1, "findings": [{"id": "f1"}]},
                "_citation_meta": {
                    "findings": [
                        {
                            "id": "f1",
                            "label": "BITS Transfer Job",
                            "level": "high",
                            "system_name": "WS-01",
                            "time": "2026-07-01T12:00:00Z",
                            "severity_id": 4,
                        }
                    ]
                },
            },
            {
                "name": "get_document",
                "status": "ok",
                "_result_for_model": {},
                "_citation_meta": {
                    "doc_id": "abc123",
                    "index": "evtx-v2",
                    "label": "evtx-v2/abc123",
                },
            },
        ]
        report = _build_report(
            job=job,
            stop_reason=InvestigationTriageJob.STOP_COMPLETED,
            usage={
                "steps_used": 5,
                "wall_clock_seconds": 10,
                "tokens_in": 100,
                "tokens_out": 20,
                "docs_fetched": 2,
                "leads_proposed": 1,
            },
            proposed_lead_ids=["lead_abc"],
            assistant_content="Reviewed BITS and PowerShell evidence on WS-01.",
            tool_summaries=tool_summaries,
        )
        self.assertIsNotNone(report)
        assert report is not None
        for cite in report["citations"]:
            self.assertNotIn("level", cite)
            self.assertNotIn("system_name", cite)
            self.assertNotIn("severity_id", cite)
            self.assertNotIn("time", cite)
        self.assertTrue(any(c["type"] == "finding" for c in report["citations"]))
        self.assertTrue(any(c["type"] == "document" for c in report["citations"]))

    def test_evidence_pass_requires_evtx_indices(self):
        from enterprise.investigation_assistant.triage_orchestrator import (
            _tool_satisfies_evidence_pass,
        )

        self.assertFalse(
            _tool_satisfies_evidence_pass(
                "search_org",
                {
                    "query": {
                        "bool": {
                            "must": [
                                {"term": {"event.category": "authentication"}},
                            ]
                        }
                    }
                },
                {"status": "ok", "_result_for_model": {"total": 0, "hits": []}},
            )
        )
        self.assertTrue(
            _tool_satisfies_evidence_pass(
                "search_org",
                {
                    "indices": ["evtx"],
                    "query": {"terms": {"metadata.event_code": ["4104", "4103"]}},
                },
                {"status": "ok", "_result_for_model": {"total": 0, "hits": []}},
            )
        )
        self.assertTrue(
            _tool_satisfies_evidence_pass(
                "list_findings",
                {},
                {
                    "status": "ok",
                    "_result_for_model": {"total": 2, "findings": [{"id": "a"}, {"id": "b"}]},
                },
            )
        )

    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_evidence_hunt_nudge_before_early_complete(self, _inf, mock_prov):
        """Model cannot complete on prose-only until EVTX search or max nudges."""
        mock_prov.return_value = MockProvider(
            [
                LLMResponse(
                    content="I will list systems next.",
                    finish_reason="stop",
                ),
                LLMResponse(
                    content="",
                    finish_reason="tool_calls",
                    tool_calls=[
                        ToolCallRequest(
                            id="c-evtx",
                            name="search_org",
                            arguments={
                                "indices": ["evtx"],
                                "query": {"terms": {"metadata.event_code": ["4104", "4103"]}},
                                "size": 10,
                            },
                        )
                    ],
                ),
                LLMResponse(
                    content="EVTX hunt complete; thin coverage for contoso.",
                    finish_reason="stop",
                ),
            ]
        )
        self._auth(self.user_a)
        resp = self._create(self.org_a.id, key="idem-evtx-hunt-nudge")
        self.assertEqual(resp.status_code, 202)
        job = InvestigationTriageJob.objects.get(id=resp.json()["id"])
        job.refresh_from_db()
        self.assertEqual(job.status, InvestigationTriageJob.STATUS_COMPLETED)
        tool_names = [
            e.tool_name
            for e in job.trace_events.filter(
                event_type=InvestigationTriageTraceEvent.EVENT_TOOL_CALL
            )
        ]
        self.assertIn("search_org", tool_names)

    def test_windows_evtx_hunt_capability_bundle(self):
        from enterprise.investigation_assistant.tools.executors import (
            ToolContext,
            _describe_capability,
        )

        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            leads_enabled=True,
        )
        result = _describe_capability({"topic": "windows_evtx_hunt"}, ctx)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload.get("indices"), ["evtx"])
        self.assertTrue(result.payload.get("example_queries"))

    def test_triage_search_hit_compaction_is_slim(self):
        from enterprise.investigation_assistant.tools.executors import _compact_search_hit

        blob = "A" * 800
        hit = {
            "_index": "evtx-v2",
            "_id": "doc-1",
            "_source": {
                "case_name": "contoso",
                "@timestamp": "2026-07-26T00:00:00Z",
                "activity_name": "Process Activity",
                "device": {"hostname": "WS-01"},
                "metadata": {"event_code": "4104"},
                "process": {"cmd_line": "powershell -e " + ("B" * 400)},
                "search_blob": blob,
                "unmapped": {"huge": "C" * 2000},
            },
        }
        triage_row = _compact_search_hit(hit, case_name="contoso", triage=True)
        assert triage_row is not None
        self.assertEqual(triage_row["hostname"], "WS-01")
        self.assertEqual(triage_row["event_code"], "4104")
        self.assertLessEqual(len(triage_row["search_blob"]), 220)
        self.assertNotIn("unmapped", triage_row)
        self.assertNotIn("device", triage_row)
        full_row = _compact_search_hit(hit, case_name="contoso", triage=False)
        assert full_row is not None
        self.assertIn("unmapped", full_row)
        self.assertIn("file", full_row)
        self.assertIn("package", full_row)

    def test_compact_chat_after_llm_timeout_keeps_last_two_tools(self):
        from enterprise.investigation_assistant.providers.base import ChatMessage
        from enterprise.investigation_assistant.triage_orchestrator import (
            _compact_chat_after_llm_timeout,
        )

        messages = [
            ChatMessage(role="system", content="sys"),
            ChatMessage(role="user", content="go"),
            ChatMessage(role="tool", tool_call_id="c1", name="list_findings", content="BIG1"),
            ChatMessage(role="tool", tool_call_id="c2", name="search_org", content="BIG2"),
            ChatMessage(role="tool", tool_call_id="c3", name="get_document", content="BIG3"),
        ]
        out = _compact_chat_after_llm_timeout(messages)
        self.assertEqual(out[2].content.find("compacted after LLM timeout") >= 0, True)
        self.assertEqual(out[3].content, "BIG2")
        self.assertEqual(out[4].content, "BIG3")

    def test_guaranteed_minimal_report_always_schema_valid(self):
        import jsonschema

        from enterprise.investigation_assistant.flags import (
            empty_triage_usage,
            triage_job_budget_defaults,
        )
        from enterprise.investigation_assistant.triage_orchestrator import (
            _guaranteed_minimal_report,
            _load_report_schema,
        )

        job = InvestigationTriageJob.objects.create(
            id="job_report_guarantee_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="report-guarantee-001",
            budgets=triage_job_budget_defaults(),
            usage=empty_triage_usage(),
            progress={},
            proposed_lead_ids=["lead_abc"],
        )
        report = _guaranteed_minimal_report(
            job=job,
            stop_reason="playbook_invalid",  # not in report schema — must coerce
            usage={"steps_used": 3, "wall_clock_seconds": 9},
            proposed_lead_ids=["lead_abc"],
            summary="",
        )
        self.assertEqual(report["stop_reason"], "internal_error")
        jsonschema.validate(instance=report, schema=_load_report_schema())

    def test_report_schema_accepts_structured_benchmark_fields(self):
        """Optional artifact/ATT&CK/timeline/root-cause fields remain schema-valid."""
        import jsonschema

        from enterprise.investigation_assistant.triage_orchestrator import (
            _load_report_schema,
            _sanitize_report_for_schema,
        )

        report = {
            "job_id": "job_struct_fields_001",
            "organization_id": self.org_a.id,
            "generated_at": "2024-01-15T12:00:00Z",
            "summary": "Synthetic structured report for schema coverage.",
            "top_findings": [
                {
                    "title": "Run key persistence",
                    "explanation": "Suspicious Run key on WS-01.",
                    "severity_hint": "high",
                    "citations": [
                        {
                            "type": "document",
                            "id": "doc-run-key-1",
                            "index": "registry",
                            "organization_id": self.org_a.id,
                            "label": "Run key",
                        }
                    ],
                    "corroboration_status": "single_source",
                    "artifact_type": "registry",
                    "artifact_path": (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Evil"),
                    "timestamp": "2024-01-15T11:58:00Z",
                    "attack_technique_id": "T1547.001",
                }
            ],
            "suggested_pivots": [],
            "coverage_gaps": [],
            "citations": [
                {
                    "type": "document",
                    "id": "doc-run-key-1",
                    "index": "registry",
                    "organization_id": self.org_a.id,
                    "label": "Run key",
                }
            ],
            "proposed_lead_ids": [],
            "stop_reason": "completed",
            "budget_usage": {
                "steps_used": 1,
                "wall_clock_seconds": 2,
                "tokens_in": 10,
                "tokens_out": 10,
                "docs_fetched": 1,
                "leads_proposed": 0,
            },
            "root_cause": {
                "description": "User executed a dropper that wrote a Run key.",
                "host": "WS-01",
                "user": r"contoso\alice",
                "artifact_path": r"C:\Users\alice\Downloads\update.exe",
                "attack_technique_id": "T1204.002",
            },
            "patient_zero": {
                "host": "WS-01",
                "user": r"contoso\alice",
                "first_seen": "2024-01-15T11:55:00Z",
                "description": "First host with the dropper and Run key.",
            },
            "ordered_timeline": [
                {
                    "order": 1,
                    "description": "Dropper executed",
                    "timestamp": "2024-01-15T11:55:00Z",
                    "artifact_type": "process",
                    "artifact_path": r"C:\Users\alice\Downloads\update.exe",
                    "attack_technique_id": "T1204.002",
                },
                {
                    "order": 2,
                    "description": "Persistence via Run key",
                    "timestamp": "2024-01-15T11:58:00Z",
                    "artifact_type": "registry",
                    "artifact_path": (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Evil"),
                    "attack_technique_id": "T1547.001",
                },
            ],
        }
        cleaned = _sanitize_report_for_schema(report, organization_id=self.org_a.id)
        self.assertEqual(cleaned["top_findings"][0]["attack_technique_id"], "T1547.001")
        self.assertEqual(cleaned["patient_zero"]["host"], "WS-01")
        self.assertEqual(len(cleaned["ordered_timeline"]), 2)
        jsonschema.validate(instance=cleaned, schema=_load_report_schema())

        # Invalid ATT&CK ids are dropped rather than failing the whole report.
        report["top_findings"][0]["attack_technique_id"] = "not-a-technique"
        cleaned2 = _sanitize_report_for_schema(report, organization_id=self.org_a.id)
        self.assertNotIn("attack_technique_id", cleaned2["top_findings"][0])
        jsonschema.validate(instance=cleaned2, schema=_load_report_schema())

    def test_kickoff_lists_open_cases_for_reuse(self):
        from enterprise.investigation_assistant.triage_orchestrator import (
            _triage_kickoff_user_message,
        )
        from processor.models import InvestigationCase

        InvestigationCase.objects.create(
            id="ic_kickoff_reuse_001",
            organization=self.org_a,
            title="Lateral Movement via WMIEXEC",
            summary="Existing campaign case for contoso\\alice on WS-01.",
            severity="high",
            status=InvestigationCase.STATUS_OPEN,
            source=InvestigationCase.SOURCE_AI_CREATED,
            created_by=self.user_a,
        )
        job = InvestigationTriageJob(
            id="job_kickoff_reuse_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            context={},
            budgets={},
            usage={},
            progress={},
        )
        msg = _triage_kickoff_user_message(job)
        self.assertIn("ic_kickoff_reuse_001", msg)
        self.assertIn("Lateral Movement via WMIEXEC", msg)
        self.assertIn("reuse", msg.lower())
