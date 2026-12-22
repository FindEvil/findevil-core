"""Phase 5 guardrailed auto-triage: hook, policy, playbooks, filters (AC-P5)."""

from __future__ import annotations

from unittest.mock import patch

from django.contrib.auth.models import User
from django.db import transaction
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.auto_triage_hook import (
    maybe_enqueue_auto_triage_after_detection_run,
)
from enterprise.investigation_assistant.auto_triage_settings import (
    get_or_create_auto_triage_settings,
)
from enterprise.investigation_assistant.playbook_loader import (
    load_playbook,
    validate_all_shipped_playbooks,
)
from enterprise.investigation_assistant.triage_job_service import (
    InternalCreateResult,
    create_auto_triage_job,
)
from processor.models import (
    DetectionRun,
    InvestigationAutoTriageSkip,
    InvestigationLead,
    InvestigationTriageJob,
    Organization,
    ProcessedFile,
    System,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
    CELERY_TASK_ALWAYS_EAGER=True,
    CELERY_TASK_EAGER_PROPAGATES=True,
)
class InvestigationAutoTriageTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam",
            folder_path="fabrikam",
            investigation_ai_enabled=True,
        )
        self.system_a = System.objects.create(
            organization=self.org_a,
            name="WS-01",
            folder_path="WS-01",
        )
        self.pf_a = ProcessedFile.objects.create(
            system=self.system_a,
            file_path="/tmp/contoso/WS-01/Security.evtx",
            parser_name="evtx",
        )
        self.user_a = make_tenant("auto_triage_a", self.org_a)
        self.user_b = make_tenant("auto_triage_b", self.org_b)
        self.client = APIClient()

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    def _completed_run(self, org=None, system=None, pf=None) -> DetectionRun:
        org = org or self.org_a
        system = system or self.system_a
        pf = pf or self.pf_a
        return DetectionRun.objects.create(
            organization=org,
            system=system,
            processed_file=pf,
            status="completed",
            idempotency_key=f"run-{org.id}-{DetectionRun.objects.count()}",
            rules_total=1,
        )

    def test_playbooks_validate_against_schema(self):
        validate_all_shipped_playbooks()

    def test_ac_p5_policy_off_records_skip(self):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = False
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])
        run = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run)
        skip = InvestigationAutoTriageSkip.objects.filter(organization=self.org_a).latest(
            "skipped_at"
        )
        self.assertEqual(skip.skip_reason, InvestigationAutoTriageSkip.SKIP_POLICY_OFF)
        self.assertEqual(InvestigationTriageJob.objects.filter(organization=self.org_a).count(), 0)

    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.auto_triage_hook.create_auto_triage_job")
    def test_ac_p5_hook_enqueues_with_pinned_playbook(self, mock_create, _inf):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])

        job = InvestigationTriageJob.objects.create(
            id="job_auto_test_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_AFTER_DETECTIONS,
            idempotency_key="auto-idem-001",
            playbook_id="platform-dfir-hunt",
            playbook_version="1.0.0",
            trigger_context={"detection_run_ids": ["run-1"]},
        )
        mock_create.return_value = InternalCreateResult(job=job, created=True)

        run = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run)

        mock_create.assert_called_once()
        kwargs = mock_create.call_args.kwargs
        self.assertEqual(kwargs["org"].id, self.org_a.id)
        self.assertEqual(kwargs["playbook"].playbook_id, "platform-dfir-hunt")
        self.assertEqual(kwargs["playbook"].version, "1.1.0")
        self.assertIn("detection_run_ids", kwargs["trigger_context"])

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p5_public_post_rejects_after_detections(self, _inf):
        self._auth(self.user_a)
        resp = self.client.post(
            f"/api/organizations/{self.org_a.id}/investigation-assistant/triage-jobs/",
            {"trigger": "after_detections"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="after-detections-key-001",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["code"], "unsupported_trigger")

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p5_status_includes_auto_triage_fields(self, _inf):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-assistant/status/"
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertTrue(body["ai_auto_triage_enabled"])
        self.assertTrue(body["auto_triage_effective"])
        self.assertIsNotNone(body["auto_triage_banner_message"])

    def test_ac_p5_needs_review_leads_filter(self):
        job = InvestigationTriageJob.objects.create(
            id="job_needs_review_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_COMPLETED,
            trigger=InvestigationTriageJob.TRIGGER_AFTER_DETECTIONS,
            idempotency_key="nr-idem-001",
            proposed_lead_ids=["lead_high_001"],
        )
        InvestigationLead.objects.create(
            id="lead_high_001",
            organization=self.org_a,
            title="Credential abuse on WS-01",
            summary="Suspicious logon pattern on contoso host.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            severity_hint="high",
            source_triage_job=job,
            created_by=self.user_a,
        )
        InvestigationLead.objects.create(
            id="lead_low_001",
            organization=self.org_a,
            title="Low noise",
            summary="Benign activity.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            severity_hint="low",
            created_by=self.user_a,
        )
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-leads/?needs_review=true"
        )
        self.assertEqual(resp.status_code, 200)
        ids = {r["id"] for r in resp.json()["results"]}
        self.assertEqual(ids, {"lead_high_001"})

    def test_ac_p5_cross_org_settings_isolation(self):
        self._auth(self.user_a)
        resp_b = self.client.get(
            f"/api/organizations/{self.org_b.id}/investigation-ai/auto-triage-settings/"
        )
        self.assertEqual(resp_b.status_code, 403)

    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.auto_triage_hook.create_auto_triage_job")
    def test_ac_p5_concurrency_skip(self, mock_create, _inf):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])
        InvestigationTriageJob.objects.create(
            id="job_active_001",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="active-manual-001",
        )
        mock_create.return_value = InternalCreateResult(error_code="triage_job_active")
        run = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run)
        skip = InvestigationAutoTriageSkip.objects.filter(organization=self.org_a).latest(
            "skipped_at"
        )
        self.assertEqual(skip.skip_reason, InvestigationAutoTriageSkip.SKIP_CONCURRENCY_ACTIVE)

    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(False, None),
    )
    def test_ac_p5_inference_skip(self, _inf):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])
        run = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run)
        skip = InvestigationAutoTriageSkip.objects.filter(organization=self.org_a).latest(
            "skipped_at"
        )
        self.assertEqual(skip.skip_reason, InvestigationAutoTriageSkip.SKIP_INFERENCE_UNAVAILABLE)

    @override_settings(CELERY_TASK_ALWAYS_EAGER=False)
    @patch("enterprise.investigation_ai.tasks.run_investigation_triage_job.delay")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_auto_triage_enqueue_waits_for_transaction_commit(
        self, _hook_inf, _flags_inf, mock_delay
    ):
        """Celery must not run until the hook's atomic block commits the job row."""
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])
        run = self._completed_run()
        with self.captureOnCommitCallbacks(execute=True):
            with transaction.atomic():
                maybe_enqueue_auto_triage_after_detection_run(run)
                mock_delay.assert_not_called()
        mock_delay.assert_called_once()

    @override_settings(CELERY_TASK_ALWAYS_EAGER=False)
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_create_manual_triage_enqueue_waits_for_commit(self, _inf):
        delay_calls: list[tuple[str, int]] = []

        def capture_delay(job_id: str, org_id: int):
            delay_calls.append((job_id, org_id))

        playbook = load_playbook("platform-dfir-hunt", "1.0.0")
        with patch(
            "enterprise.investigation_ai.tasks.run_investigation_triage_job.delay",
            side_effect=capture_delay,
        ):
            with self.captureOnCommitCallbacks(execute=True):
                with transaction.atomic():
                    result = create_auto_triage_job(
                        org=self.org_a,
                        idempotency_key="commit-test-idem-001",
                        playbook=playbook,
                        trigger_context={"detection_run_ids": ["run-commit-test"]},
                    )
                    self.assertIsNotNone(result.job)
                    self.assertEqual(delay_calls, [])
            self.assertEqual(len(delay_calls), 1)
            self.assertEqual(delay_calls[0][0], result.job.id)

    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.auto_triage_hook.create_auto_triage_job")
    def test_recoverable_concurrency_skip_leaves_window_open_for_retry(self, mock_create, _inf):
        """Recoverable skips must not mark the debounce window handled (CON-P5-003)."""
        from processor.models import InvestigationAutoTriageDebounceWindow

        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])

        job = InvestigationTriageJob.objects.create(
            id="job_retry_after_concurrency",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_AFTER_DETECTIONS,
            idempotency_key="retry-after-concurrency",
            playbook_id="platform-dfir-hunt",
            playbook_version="1.0.0",
            trigger_context={"detection_run_ids": ["run-retry"]},
        )
        mock_create.side_effect = [
            InternalCreateResult(error_code="triage_job_active"),
            InternalCreateResult(job=job, created=True),
        ]

        run1 = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run1)
        window = InvestigationAutoTriageDebounceWindow.objects.get(organization=self.org_a)
        self.assertFalse(window.handled)

        run2 = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run2)
        window.refresh_from_db()
        self.assertTrue(window.handled)
        self.assertEqual(window.enqueued_job_id, job.id)
        self.assertEqual(mock_create.call_count, 2)

    @patch(
        "enterprise.investigation_assistant.auto_triage_hook.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.auto_triage_hook.create_auto_triage_job")
    def test_debounce_batch_accumulates_system_ids(self, mock_create, _inf):
        settings = get_or_create_auto_triage_settings(self.org_a)
        settings.ai_auto_triage_enabled = True
        settings.save(update_fields=["ai_auto_triage_enabled", "updated_at"])

        system_b = System.objects.create(
            organization=self.org_a,
            name="HOST-B",
            folder_path="HOST-B",
        )
        pf_b = ProcessedFile.objects.create(
            system=system_b,
            file_path="/tmp/contoso/HOST-B/Security.evtx",
            parser_name="evtx",
        )
        job = InvestigationTriageJob.objects.create(
            id="job_multi_system_batch",
            organization=self.org_a,
            created_by=self.user_a,
            status=InvestigationTriageJob.STATUS_QUEUED,
            trigger=InvestigationTriageJob.TRIGGER_AFTER_DETECTIONS,
            idempotency_key="multi-system-batch",
            playbook_id="platform-dfir-hunt",
            playbook_version="1.0.0",
            trigger_context={"detection_run_ids": ["run-a", "run-b"]},
        )
        mock_create.side_effect = [
            InternalCreateResult(error_code="triage_job_active"),
            InternalCreateResult(job=job, created=True),
        ]

        run_a = self._completed_run()
        maybe_enqueue_auto_triage_after_detection_run(run_a)
        run_b = self._completed_run(system=system_b, pf=pf_b)
        maybe_enqueue_auto_triage_after_detection_run(run_b)

        kwargs = mock_create.call_args.kwargs
        self.assertEqual(
            sorted(kwargs["trigger_context"]["system_ids"]),
            sorted([self.system_a.id, system_b.id]),
        )
        self.assertEqual(
            sorted(kwargs["context"]["system_ids"]),
            sorted([self.system_a.id, system_b.id]),
        )

    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    def test_ac_p5_settings_patch_toggle(self, _inf):
        self._auth(self.user_a)
        resp = self.client.patch(
            f"/api/organizations/{self.org_a.id}/investigation-ai/auto-triage-settings/",
            {"ai_auto_triage_enabled": True},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ai_auto_triage_enabled"])
