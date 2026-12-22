"""Non-EVTX debounced post-parse detection autorun tests."""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from processor.models import (
    Detection,
    DetectionAutorunLease,
    DetectionRun,
    Organization,
    ProcessedFile,
    System,
)
from processor.parsers.detection.non_evtx_autorun import (
    NON_EVTX_AUTORUN_SCHEMA_VERSION,
    _debounce_cache_key,
    compute_non_evtx_idempotency_key,
    enqueue_non_evtx_detection_autorun,
    maybe_flush_non_evtx_autorun,
    parser_name_triggers_non_evtx_detection_autorun,
    run_non_evtx_detection_autorun_for_scope,
    schedule_non_evtx_detection_autorun,
    sigma_rule_eligible_for_post_parse_autorun,
)
from processor.parsers.detection.sigma_esql import PLATFORM_PACK_SOURCE_REPO

MFT_SIGMA = (
    "title: MFT ADS in Downloads\n"
    "id: 33333333-4444-5555-6666-777777777777\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "detection:\n"
    "  selection:\n"
    "    file.path|contains: '\\\\Downloads\\\\'\n"
    "  condition: selection\n"
    "level: high\n"
)

EVTX_SIGMA = (
    "title: Suspicious Event\n"
    "id: 11111111-2222-3333-4444-555555555555\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: ps_script\n"
    "detection:\n"
    "  selection:\n"
    "    EventID: 4104\n"
    "  condition: selection\n"
    "level: high\n"
)

SIGNAL_ONLY_SIGMA = (
    "title: Context Only\n"
    "id: 22222222-3333-4444-5555-666666666666\n"
    "tags:\n"
    "  - signal_only\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "detection:\n"
    "  selection:\n"
    "    file.path|contains: 'temp'\n"
    "  condition: selection\n"
    "level: low\n"
)


class NonEvtxDetectionAutorunTests(TestCase):
    def setUp(self):
        cache.clear()
        self.org = Organization.objects.create(name="Acme", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
        )
        self.pf = ProcessedFile.objects.create(
            system=self.system,
            file_path="/evidence/contoso/WS-01/$MFT",
            parser_name="mft2es",
            status="COMPLETED",
        )
        self.mft_rule = Detection.objects.create(
            name="platform_mft",
            type="sigma",
            content=MFT_SIGMA,
            source_repo=PLATFORM_PACK_SOURCE_REPO,
            source_path="platform/mft.yml",
            is_enabled=True,
        )
        Detection.objects.create(
            name="platform_evtx",
            type="sigma",
            content=EVTX_SIGMA,
            source_repo=PLATFORM_PACK_SOURCE_REPO,
            source_path="platform/evtx.yml",
            is_enabled=True,
        )
        Detection.objects.create(
            name="platform_signal",
            type="sigma",
            content=SIGNAL_ONLY_SIGMA,
            source_repo=PLATFORM_PACK_SOURCE_REPO,
            source_path="platform/signal.yml",
            is_enabled=True,
        )

    def tearDown(self):
        cache.clear()

    def test_parser_dispatch_gate(self):
        self.assertTrue(parser_name_triggers_non_evtx_detection_autorun("mft2es"))
        self.assertTrue(parser_name_triggers_non_evtx_detection_autorun("registry"))
        self.assertFalse(parser_name_triggers_non_evtx_detection_autorun("evtx"))

    def test_idempotency_key_schema_version_two(self):
        key = compute_non_evtx_idempotency_key("contoso", "WS-01", 1_700_000_000)
        self.assertEqual(len(key), 64)
        self.assertNotEqual(
            key,
            compute_non_evtx_idempotency_key("contoso", "WS-01", 1_700_000_120),
        )
        self.assertEqual(NON_EVTX_AUTORUN_SCHEMA_VERSION, "2")

    def test_sigma_tag_filtering(self):
        self.assertTrue(sigma_rule_eligible_for_post_parse_autorun(MFT_SIGMA))
        self.assertTrue(sigma_rule_eligible_for_post_parse_autorun(SIGNAL_ONLY_SIGMA))
        self.assertFalse(
            sigma_rule_eligible_for_post_parse_autorun(
                MFT_SIGMA.replace("level: high", "tags:\n  - autorun.post_parse:false")
            )
        )

    @patch("processor.tasks.run_non_evtx_detection_autorun.apply_async")
    def test_schedule_extends_debounce(self, mock_apply):
        schedule_non_evtx_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )
        first_countdown = mock_apply.call_args.kwargs["countdown"]
        schedule_non_evtx_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )
        second_countdown = mock_apply.call_args.kwargs["countdown"]
        self.assertGreaterEqual(second_countdown, first_countdown - 1)

    @override_settings(NON_EVTX_AUTORUN_DEBOUNCE_SECONDS=120, NON_EVTX_AUTORUN_MAX_WAIT_SECONDS=600)
    def test_max_wait_forces_flush(self):
        key = _debounce_cache_key(self.org.id, self.system.id)
        now = time.time()
        cache.set(
            key,
            {
                "first_at": now - 601,
                "last_at": now - 1,
                "debounce_bucket": 1_700_000_000,
                "processed_file_id": self.pf.id,
            },
            timeout=900,
        )
        with patch(
            "processor.parsers.detection.non_evtx_autorun.enqueue_non_evtx_detection_autorun",
            return_value="dispatched",
        ) as mock_enqueue:
            status = maybe_flush_non_evtx_autorun(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                flush_deadline=now - 600,
            )
        self.assertEqual(status, "dispatched")
        mock_enqueue.assert_called_once()

    @patch("processor.tasks.run_non_evtx_detection_autorun.delay")
    def test_enqueue_coalesces_when_active_run(self, mock_delay):
        active = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="running",
            idempotency_key="a" * 64,
            started_at=timezone.now(),
        )
        DetectionAutorunLease.objects.create(
            organization=self.org,
            system=self.system,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_NON_EVTX,
            active_run=active,
            generation=1,
        )
        status = enqueue_non_evtx_detection_autorun(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
            debounce_bucket=1,
        )
        self.assertEqual(status, "coalesced")
        mock_delay.assert_not_called()
        lease = DetectionAutorunLease.objects.get(
            organization=self.org,
            system=self.system,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_NON_EVTX,
        )
        self.assertTrue(lease.needs_rerun)

    def test_run_skips_evtx_index_finding_tier_unchanged(self):
        esql_result = {
            "columns": [{"name": "_id"}, {"name": "_index"}, {"name": "time"}],
            "values": [["hit-mft-1", "mft", 1704192686000]],
        }
        upserted = []

        def fake_upsert(_es, docs):
            upserted.extend(docs)
            return len(docs), 0

        with (
            patch(
                "processor.parsers.detection.non_evtx_autorun.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch(
                "processor.parsers.detection.non_evtx_autorun.host_index_has_data",
                return_value=True,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.ensure_findings_index_and_alias",
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.bulk_upsert_findings",
                side_effect=fake_upsert,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.emit_detection_signals",
            ) as mock_signals,
        ):
            run = run_non_evtx_detection_autorun_for_scope(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                debounce_bucket=42,
            )
        self.assertEqual(run.status, "completed")
        self.assertEqual(mock_esql.call_count, 2)
        self.assertEqual(len(upserted), 1)
        self.assertEqual(upserted[0]["unmapped"]["rule_engine"], "esql")
        mock_signals.assert_called_once()
        self.assertEqual(len(mock_signals.call_args[0][1]), 1)

    def test_run_signal_only_routes_to_signal_emission_not_findings(self):
        esql_result = {
            "columns": [{"name": "_id"}, {"name": "_index"}, {"name": "time"}],
            "values": [["hit-sig-1", "mft", 1704192686000]],
        }
        upserted: list = []
        emitted_signals: list = []

        def fake_upsert(_es, docs):
            upserted.extend(docs)
            return len(docs), 0

        def fake_emit(_es, signals, *, detection_run_id=None):
            emitted_signals.extend(signals)
            return len(signals)

        Detection.objects.filter(name="platform_mft").update(is_enabled=False)

        with (
            patch(
                "processor.parsers.detection.non_evtx_autorun.execute_esql_query",
                return_value=esql_result,
            ) as mock_esql,
            patch(
                "processor.parsers.detection.non_evtx_autorun.host_index_has_data",
                return_value=True,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.ensure_findings_index_and_alias",
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.bulk_upsert_findings",
                side_effect=fake_upsert,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.emit_detection_signals",
                side_effect=fake_emit,
            ),
        ):
            run = run_non_evtx_detection_autorun_for_scope(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                debounce_bucket=43,
            )
        self.assertEqual(run.status, "completed")
        self.assertEqual(mock_esql.call_count, 1)
        self.assertEqual(len(upserted), 0)
        self.assertEqual(len(emitted_signals), 1)
        self.assertEqual(emitted_signals[0]["tier"], "signal")
        self.assertEqual(
            emitted_signals[0]["rule_id"],
            "22222222-3333-4444-5555-666666666666",
        )

    def test_autorun_post_parse_false_not_executed(self):
        opt_out_sigma = MFT_SIGMA.replace(
            "level: high",
            "tags:\n  - autorun.post_parse:false",
        )
        Detection.objects.create(
            name="platform_opt_out",
            type="sigma",
            content=opt_out_sigma,
            source_repo=PLATFORM_PACK_SOURCE_REPO,
            source_path="platform/optout.yml",
            is_enabled=True,
        )
        with (
            patch(
                "processor.parsers.detection.non_evtx_autorun.execute_esql_query",
            ) as mock_esql,
            patch(
                "processor.parsers.detection.non_evtx_autorun.host_index_has_data",
                return_value=True,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.ensure_findings_index_and_alias",
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.bulk_upsert_findings",
                return_value=(0, 0),
            ),
        ):
            run = run_non_evtx_detection_autorun_for_scope(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                debounce_bucket=44,
            )
        self.assertEqual(run.status, "completed")
        self.assertEqual(mock_esql.call_count, 2)

    def test_idempotent_completed_run_not_duplicated(self):
        case = "contoso"
        host = "WS-01"
        bucket = 99
        key = compute_non_evtx_idempotency_key(case, host, bucket)
        existing = DetectionRun.objects.create(
            organization=self.org,
            system=self.system,
            processed_file=self.pf,
            status="completed",
            idempotency_key=key,
            findings_emitted=3,
        )
        with patch(
            "processor.parsers.detection.non_evtx_autorun.bulk_upsert_findings",
        ) as mock_upsert:
            run = run_non_evtx_detection_autorun_for_scope(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                debounce_bucket=bucket,
            )
        self.assertEqual(run.id, existing.id)
        mock_upsert.assert_not_called()

    def test_run_skips_empty_index(self):
        with (
            patch(
                "processor.parsers.detection.non_evtx_autorun.host_index_has_data",
                return_value=False,
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.execute_esql_query",
            ) as mock_esql,
            patch(
                "processor.parsers.detection.non_evtx_autorun.elasticsearch_client_from_settings",
                return_value=MagicMock(),
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.ensure_findings_index_and_alias",
            ),
            patch(
                "processor.parsers.detection.non_evtx_autorun.bulk_upsert_findings",
                return_value=(0, 0),
            ),
        ):
            run = run_non_evtx_detection_autorun_for_scope(
                organization_id=self.org.id,
                system_id=self.system.id,
                processed_file_id=self.pf.id,
                debounce_bucket=7,
            )
        self.assertEqual(run.status, "completed")
        mock_esql.assert_not_called()

    def test_non_evtx_task_registered(self):
        from processor import tasks

        self.assertTrue(hasattr(tasks, "run_non_evtx_detection_autorun"))
        self.assertEqual(tasks.run_non_evtx_detection_autorun.queue, "detections")
        self.assertEqual(tasks.run_non_evtx_detection_autorun.max_retries, 2)

    def test_process_parser_task_wires_non_evtx_schedule(self):
        import inspect

        from processor import tasks

        source = inspect.getsource(tasks.process_parser_task)
        self.assertIn("schedule_non_evtx_detection_autorun", source)
        self.assertIn("parser_name_triggers_non_evtx_detection_autorun", source)
