"""Detection autorun orchestration tests (AC-001 through AC-004)."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from processor.models import (
    DetectionAutorunLease,
    DetectionRun,
    Organization,
    ProcessedFile,
    System,
)
from processor.parsers.detection.autorun import (
    compute_idempotency_key,
    enqueue_detection_autorun,
    run_detection_autorun_for_scope,
    select_autorun_rules,
)
from processor.parsers.detection.evtx_autorun_gate import (
    is_high_signal_evtx_path,
    is_sysmon_evtx_path,
)
from processor.parsers.detection.finding_builder import (
    build_detection_finding,
    sigma_level_to_severity_id,
)
from processor.parsers.detection.findings_es import compute_finding_doc_id
from processor.parsers.detection.import_rules import import_sigma_rule_from_yaml
from processor.parsers.detection.rule_engine import TranslatedRule
from processor.parsers.detection.sigma_engine import (
    SigmaRuleEngine,
    inject_tenant_scope,
    is_evtx_compatible_sigma_content,
)

SAMPLE_RULE = """
title: Test PS Rule
id: 11111111-2222-3333-4444-555555555555
status: test
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Get-Process'
  condition: selection
level: high
"""

LINUX_CRONTAB_RULE = """
title: Modifying Crontab
id: af202fd3-7bff-4212-a25a-fb34606cfcbe
status: test
description: Detects suspicious modification of crontab file.
logsource:
  product: linux
  service: cron
detection:
  keywords:
    - 'REPLACE'
  condition: keywords
level: medium
"""


class DetectionAutorunOrchestrationTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.system = System.objects.create(
            organization=self.org,
            name="host01",
            folder_path="host01",
        )
        self.pf = ProcessedFile.objects.create(
            system=self.system,
            file_path="/tmp/Windows/System32/winevt/Logs/Security.evtx",
            parser_name="evtx",
            status="COMPLETED",
        )
        self.detection, _ = import_sigma_rule_from_yaml(
            SAMPLE_RULE,
            source_path="builtin/powershell/test.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )

    def test_idempotency_key_stable(self):
        key = compute_idempotency_key("Acme", "host01", 1)
        self.assertEqual(key, compute_idempotency_key("Acme", "host01", 1))
        self.assertNotEqual(key, compute_idempotency_key("Acme", "host01", 2))
        self.assertEqual(len(key), 64)

    def test_select_autorun_rules_includes_hayabusa_only(self):
        sigmahq, _ = import_sigma_rule_from_yaml(
            SAMPLE_RULE.replace("555555555555", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"),
            source_path="windows/ps/other.yml",
            source_repo="https://github.com/SigmaHQ/sigma",
        )
        rules = select_autorun_rules(self.org.id)
        self.assertIn(self.detection, rules)
        self.assertNotIn(sigmahq, rules)
        self.assertEqual([r.id for r in rules], [self.detection.id])

    def test_disabled_rule_excluded(self):
        self.detection.is_enabled = False
        self.detection.save()
        self.assertEqual(select_autorun_rules(self.org.id), [])

    def test_sysmon_pack_excluded_unless_flagged(self):
        sysmon, _ = import_sigma_rule_from_yaml(
            SAMPLE_RULE.replace("555555555555", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"),
            source_path="sysmon/process_creation/test.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        rules = select_autorun_rules(self.org.id, include_sysmon=False)
        self.assertNotIn(sysmon, rules)
        rules_sys = select_autorun_rules(self.org.id, include_sysmon=True)
        self.assertIn(sysmon, rules_sys)

    def test_linux_logsource_excluded_from_autorun(self):
        linux, _ = import_sigma_rule_from_yaml(
            LINUX_CRONTAB_RULE,
            source_path="builtin/linux.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        self.assertFalse(is_evtx_compatible_sigma_content(linux.content))
        self.assertFalse(SigmaRuleEngine().supported(linux))
        rules = select_autorun_rules(self.org.id)
        self.assertIn(self.detection, rules)
        self.assertNotIn(linux, rules)

    def test_empty_product_logsource_allowed(self):
        yaml_no_product = """
title: Category Only
id: 77777777-7777-7777-7777-777777777777
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\\evil.exe'
  condition: selection
level: medium
"""
        self.assertTrue(is_evtx_compatible_sigma_content(yaml_no_product))

    def test_artifact_family_category_is_incompatible_with_classic(self):
        mft_yaml = """
title: ADS in Downloads
id: 33333333-4444-5555-6666-777777777777
logsource:
  product: windows
  category: mft
detection:
  selection:
    file.path|contains: '\\Downloads\\'
    unmapped.is_ads: true
  condition: selection
level: high
"""
        evtx_category_yaml = SAMPLE_RULE.replace("ps_script", "evtx")
        ual_yaml = mft_yaml.replace("category: mft", "category: ual")
        eventlog_yaml = SAMPLE_RULE.replace("ps_script", "eventlog")
        self.assertFalse(is_evtx_compatible_sigma_content(mft_yaml))
        self.assertFalse(is_evtx_compatible_sigma_content(ual_yaml))
        self.assertTrue(is_evtx_compatible_sigma_content(SAMPLE_RULE))
        self.assertTrue(is_evtx_compatible_sigma_content(evtx_category_yaml))
        self.assertTrue(is_evtx_compatible_sigma_content(eventlog_yaml))
        mft, _ = import_sigma_rule_from_yaml(
            mft_yaml,
            source_path="builtin/mft.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        rules = select_autorun_rules(self.org.id)
        self.assertIn(self.detection, rules)
        self.assertNotIn(mft, rules)

    def test_high_signal_gate(self):
        self.assertTrue(is_high_signal_evtx_path("/Logs/Security.evtx"))
        self.assertTrue(
            is_high_signal_evtx_path("winevt/Logs/Microsoft-Windows-PowerShell%4Operational.evtx")
        )
        self.assertFalse(
            is_high_signal_evtx_path("Microsoft-Windows-Bluetooth-MTPEnum%4Operational.evtx")
        )
        self.assertTrue(is_sysmon_evtx_path("Microsoft-Windows-Sysmon%4Operational.evtx"))

    def test_stale_generation_skip_preserves_newer_active_run(self):
        """A duplicate task for an already-completed generation must not clear a newer active run."""
        gen2_key = compute_idempotency_key("Acme", "host01", 2)
        DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="completed",
            idempotency_key=gen2_key,
            rules_total=1,
        )
        gen3_run = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key=compute_idempotency_key("Acme", "host01", 3),
            rules_total=1,
        )
        lease = DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=3,
            active_run=gen3_run,
        )

        skipped = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=2,
        )

        self.assertEqual(skipped.status, "completed")
        lease.refresh_from_db()
        self.assertEqual(lease.active_run_id, gen3_run.id)

    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    @patch("processor.parsers.detection.autorun._execute_rule")
    def test_autorun_idempotent_takeover_on_running_replay(
        self,
        mock_exec,
        mock_parser_cls,
        mock_es_client,
        mock_reasm,
        mock_bulk,
        mock_purge,
    ):
        """Celery redelivery after worker crash must resume the orphaned run."""
        mock_exec.return_value = ([], None)
        gen_key = compute_idempotency_key("Acme", "host01", 4)
        running = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key=gen_key,
            rules_total=1,
            started_at=timezone.now(),
        )
        DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=4,
            active_run=running,
        )

        resumed = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=4,
        )

        self.assertEqual(resumed.id, running.id)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(DetectionRun.objects.filter(idempotency_key=gen_key).count(), 1)
        mock_exec.assert_called()

    @patch("processor.tasks.run_detection_autorun.delay")
    def test_enqueue_coalesces_when_active(self, mock_delay):
        lease = DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=1,
        )
        run = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key="active-key",
        )
        lease.active_run = run
        lease.save(update_fields=["active_run"])

        result = enqueue_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )
        self.assertEqual(result, "coalesced")
        mock_delay.assert_not_called()
        lease.refresh_from_db()
        self.assertTrue(lease.needs_rerun)

    @patch("processor.tasks.run_detection_autorun.delay")
    def test_enqueue_recovers_stale_running_lease(self, mock_delay):
        lease = DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=1,
        )
        run = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key="stale-key",
            started_at=timezone.now() - timezone.timedelta(minutes=10),
            rules_completed=0,
        )
        lease.active_run = run
        lease.save(update_fields=["active_run"])

        result = enqueue_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )
        self.assertEqual(result, "dispatched")
        mock_delay.assert_called_once()
        run.refresh_from_db()
        self.assertEqual(run.status, "failed")

    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    @patch("processor.parsers.detection.autorun._execute_rule")
    def test_autorun_skips_completed_idempotency(
        self,
        mock_exec,
        mock_parser_cls,
        mock_es_client,
        mock_reasm,
        mock_bulk,
        mock_purge,
    ):
        key = compute_idempotency_key("Acme", "host01", 1)
        DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="completed",
            idempotency_key=key,
            rules_total=1,
        )
        run = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=1,
        )
        self.assertEqual(run.status, "completed")
        mock_exec.assert_not_called()

    @patch("processor.tasks.run_detection_autorun.delay")
    def test_enqueue_coalesces_when_run_making_progress_past_wall_limit(self, mock_delay):
        """Runs with rules_completed > 0 must not be stale-failed by wall-clock alone."""
        lease = DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=1,
        )
        run = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key="progress-key",
            started_at=timezone.now() - timezone.timedelta(minutes=30),
            rules_completed=42,
            rules_total=100,
        )
        lease.active_run = run
        lease.save(update_fields=["active_run"])

        result = enqueue_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )

        self.assertEqual(result, "coalesced")
        mock_delay.assert_not_called()
        run.refresh_from_db()
        self.assertEqual(run.status, "running")

    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    @patch("processor.parsers.detection.autorun._execute_rule")
    def test_autorun_resumes_failed_redelivery_same_generation(
        self,
        mock_exec,
        mock_parser_cls,
        mock_es_client,
        mock_reasm,
        mock_bulk,
        mock_purge,
    ):
        """Celery redelivery after stale-fail must resume, not IntegrityError."""
        mock_exec.return_value = ([], None)
        gen_key = compute_idempotency_key("Acme", "host01", 5)
        failed = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="failed",
            idempotency_key=gen_key,
            rules_total=1,
            started_at=timezone.now() - timezone.timedelta(minutes=10),
            completed_at=timezone.now(),
            error="stale",
        )
        DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=5,
            active_run=None,
        )

        resumed = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=5,
        )

        self.assertEqual(resumed.id, failed.id)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual(DetectionRun.objects.filter(idempotency_key=gen_key).count(), 1)
        mock_exec.assert_called()

    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    @patch("processor.parsers.detection.autorun._execute_rule")
    def test_autorun_skips_failed_redelivery_superseded_generation(
        self,
        mock_exec,
        mock_parser_cls,
        mock_es_client,
        mock_reasm,
        mock_bulk,
        mock_purge,
    ):
        """Stale redelivery for an older generation must not rerun after stale-fail."""
        gen_key = compute_idempotency_key("Acme", "host01", 6)
        failed = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="failed",
            idempotency_key=gen_key,
            rules_total=1,
            error="stale",
        )
        newer = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key=compute_idempotency_key("Acme", "host01", 7),
            rules_total=1,
        )
        DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=7,
            active_run=newer,
        )

        skipped = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=6,
        )

        self.assertEqual(skipped.id, failed.id)
        self.assertEqual(skipped.status, "failed")
        mock_exec.assert_not_called()

    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    @patch("processor.parsers.detection.autorun._execute_rule")
    def test_autorun_takeover_resets_started_at(
        self,
        mock_exec,
        mock_parser_cls,
        mock_es_client,
        mock_reasm,
        mock_bulk,
        mock_purge,
    ):
        """Celery redelivery must reset started_at so stale recovery uses resume time."""
        mock_exec.return_value = ([], None)
        old_start = timezone.now() - timezone.timedelta(minutes=30)
        gen_key = compute_idempotency_key("Acme", "host01", 8)
        running = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key=gen_key,
            rules_total=1,
            started_at=old_start,
        )
        DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            generation=8,
            active_run=running,
        )

        run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            generation=8,
        )

        running.refresh_from_db()
        self.assertGreater(running.started_at, old_start)

    def test_run_detection_autorun_task_registered(self):
        """AC-001: Celery task exists on detections queue."""
        from processor import tasks

        self.assertTrue(hasattr(tasks, "run_detection_autorun"))
        self.assertEqual(tasks.run_detection_autorun.queue, "detections")


class DetectionFindingBuilderTests(TestCase):
    def test_severity_mapping(self):
        self.assertEqual(sigma_level_to_severity_id("high"), 4)
        self.assertEqual(sigma_level_to_severity_id("informational"), 1)

    def test_finding_doc_id_deterministic(self):
        doc_id = compute_finding_doc_id("case", "rule-1", "evtx", "doc-1")
        self.assertEqual(doc_id, compute_finding_doc_id("case", "rule-1", "evtx", "doc-1"))

    def test_build_finding_ocsf_shape(self):
        translated: TranslatedRule = {
            "rule_id": "11111111-2222-3333-4444-555555555555",
            "title": "Test",
            "level": "high",
            "es_query": {},
            "logsource": {},
        }
        hit = {
            "_id": "abc",
            "_source": {
                "time": 1731083772899,
                "device": {"name": "HOST01"},
                "metadata": {"original_event_uid": "200", "event_code": "4104"},
                "script": {"script_content": "Get-Process"},
            },
        }
        finding = build_detection_finding(translated, hit, case_name="Acme", system_name="host01")
        self.assertEqual(finding["class_uid"], 2004)
        self.assertEqual(finding["type"], "detection_finding")
        self.assertTrue(finding["is_alert"])

    def test_tenant_scope_injection(self):
        scoped = inject_tenant_scope({"match_all": {}}, case_name="Acme", system_name="host01")
        filters = scoped["bool"]["filter"]
        must = scoped["bool"]["must"]
        self.assertEqual(must, [{"match_all": {}}])
        self.assertEqual(
            filters,
            [
                {"term": {"case_name": "Acme"}},
                {"term": {"type": "evtx"}},
                {"term": {"system_name": "host01"}},
            ],
        )
