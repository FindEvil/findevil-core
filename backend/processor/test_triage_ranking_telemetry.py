"""Ranking LLM turn persists model call + per-role token telemetry (#726)."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.providers.base import ChatMessage, LLMResponse
from enterprise.investigation_assistant.providers.chat_completions import ChatCompletionsProvider
from enterprise.investigation_assistant.providers.config import resolve_platform_llm
from enterprise.investigation_assistant.triage_orchestrator import _record_triage_llm_turn
from processor.models import InvestigationAiTokenUsage, InvestigationTriageJob, Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_EXECUTOR_MODEL="exec-model-x"
)
class TriageRankingTelemetryTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("telemetry_user", self.org)
        self.job = InvestigationTriageJob.objects.create(
            id="job_rank_telemetry",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-rank-tel",
            budgets={},
            usage={},
            progress={},
        )

    def test_record_triage_llm_turn_uses_provider_model(self):
        platform = resolve_platform_llm()
        provider = ChatCompletionsProvider(
            api_key="x",
            base_url="http://localhost:11434/v1",
            model="exec-model-x",
        )
        response = LLMResponse(content='{"rankings":[]}', tokens_in=11, tokens_out=7)
        _record_triage_llm_turn(
            self.job,
            self.org,
            provider=provider,
            platform=platform,
            host_endpoint="http://localhost:11434/v1",
            llm_call_index=1,
            phase="investigation_triage_ranking",
            messages=[ChatMessage(role="user", content="rank")],
            response=response,
        )
        row = InvestigationAiTokenUsage.objects.get(conversation_id=self.job.id)
        self.assertEqual(row.model, "exec-model-x")
        self.assertEqual(row.phase, "investigation_triage_ranking")
        self.assertEqual(row.prompt_tokens, 11)
        self.assertEqual(self.job.model_calls.count(), 1)
