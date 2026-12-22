"""Replay storage for triage model calls."""

from __future__ import annotations

from datetime import timedelta

from django.test import TestCase, override_settings
from django.utils import timezone

from enterprise.investigation_assistant.providers.base import ChatMessage, LLMResponse
from enterprise.investigation_assistant.retention import purge_older_than
from enterprise.investigation_assistant.triage_orchestrator import _record_model_call
from processor.models import InvestigationTriageJob, InvestigationTriageModelCall, Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_TRIAGE_UNLIMITED=False)
class TriageModelCallTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("replay_user", self.org)

    def _job(self, job_id: str) -> InvestigationTriageJob:
        return InvestigationTriageJob.objects.create(
            id=job_id,
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_COMPLETED,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key=f"idem-{job_id}",
            budgets={},
            usage={},
            progress={},
        )

    def test_full_tool_result_round_trips(self):
        job = self._job("job_replay_001")
        blob = "ScriptBlock on WS-01 for contoso\\alice " + ("A" * 5000)
        _record_model_call(
            job,
            call_index=1,
            messages=[
                ChatMessage(role="system", content="Safety rules."),
                ChatMessage(
                    role="tool",
                    name="get_document",
                    tool_call_id="call_doc",
                    content=blob,
                ),
            ],
            response=LLMResponse(content="Noted the 4104 on WS-01.", tool_calls=[]),
        )
        row = InvestigationTriageModelCall.objects.get(job=job)
        self.assertEqual(row.call_index, 1)
        self.assertEqual(row.messages[1]["content"], blob)
        self.assertGreater(len(row.messages[1]["content"]), 500)
        self.assertEqual(row.response_content, "Noted the 4104 on WS-01.")
        reloaded = list(job.model_calls.order_by("call_index"))
        self.assertEqual(reloaded[0].messages[1]["content"], blob)

    def test_purge_drops_model_calls_with_the_job(self):
        job = self._job("job_replay_old")
        _record_model_call(
            job,
            call_index=1,
            messages=[ChatMessage(role="user", content="Hunt WS-01")],
            response=LLMResponse(content="done", tool_calls=[]),
        )
        call_id = InvestigationTriageModelCall.objects.get(job=job).id
        InvestigationTriageJob.objects.filter(id=job.id).update(
            created_at=timezone.now() - timedelta(days=91)
        )
        purge_older_than(days=90, dry_run=False)
        self.assertFalse(InvestigationTriageJob.objects.filter(id=job.id).exists())
        self.assertFalse(InvestigationTriageModelCall.objects.filter(id=call_id).exists())
