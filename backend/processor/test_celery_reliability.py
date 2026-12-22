"""Tests for Celery parsing reliability (idempotency, autoretry, beat schedule)."""

import os
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.models import Organization, ProcessedFile, System
from processor.tasks import (
    ENQUEUE_PARSER_FAILURE_MESSAGE,
    _dispatch_parser_task,
    _parser_result_error,
    _should_mark_parser_failed,
    enqueue_parser_for_processed_file,
    process_parser_task,
    registry_supplemental_task,
)


class ProcessParserTaskReliabilityTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="RelOrg", folder_path="RelOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="REL-HOST",
            os="Windows",
            folder_path="REL-HOST",
            status="Parsing Files",
        )
        self.processed_file = ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path="/data/raw/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=100,
        )

    @patch("processor.tasks.importlib.import_module")
    def test_completed_processed_file_skips_parser(self, mock_import):
        result = process_parser_task.run(
            self.processed_file.file_path,
            self.processed_file.parser_name,
            "",
            self.system.id,
            {"processed_file_id": self.processed_file.id},
        )
        mock_import.assert_not_called()
        self.assertTrue(result["parsed_data"]["skipped"])
        self.processed_file.refresh_from_db()
        self.assertEqual(self.processed_file.status, "COMPLETED")
        self.assertEqual(self.processed_file.records_processed, 100)

    def test_transient_error_does_not_mark_failed_before_max_retries(self):
        task = process_parser_task
        request = MagicMock(retries=0, id="task-1")
        task_request = MagicMock(request=request, max_retries=3)
        exc = ConnectionError("reset")
        self.assertFalse(_should_mark_parser_failed(task_request, exc))

    def test_transient_error_marks_failed_after_max_retries(self):
        task = process_parser_task
        request = MagicMock(retries=3, id="task-1")
        task_request = MagicMock(request=request, max_retries=3)
        exc = ConnectionError("reset")
        self.assertTrue(_should_mark_parser_failed(task_request, exc))

    def test_permanent_error_marks_failed_immediately(self):
        task = process_parser_task
        request = MagicMock(retries=0, id="task-1")
        task_request = MagicMock(request=request, max_retries=3)
        exc = ValueError("corrupt artifact")
        self.assertTrue(_should_mark_parser_failed(task_request, exc))

    def test_parser_result_error_reads_es_upload_failure(self):
        from processor.parsers.base_parser import ParserResult

        result = ParserResult(
            success=False,
            parsed_data={
                "error": "Error processing to Elasticsearch after 0:00:00: Validation Failed"
            },
        )
        self.assertIn("Validation Failed", _parser_result_error(result))

    def test_autoretry_for_includes_transient_exceptions(self):
        self.assertIn(ConnectionError, process_parser_task.autoretry_for)
        self.assertEqual(process_parser_task.max_retries, 3)
        self.assertTrue(process_parser_task.retry_backoff)
        self.assertEqual(process_parser_task.retry_backoff_max, 300)

    def test_reconcile_helper_promotes_terminal_system(self):
        from processor.tasks import _reconcile_system_parsing_terminal_state

        ProcessedFile.objects.filter(system=self.system).delete()
        self.system.status = "Parsing in Progress"
        self.system.save(update_fields=["status"])
        ProcessedFile.objects.create(
            system=self.system,
            file_name="bad.evtx",
            file_path="/data/raw/bad.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="FAILED",
        )
        _reconcile_system_parsing_terminal_state(self.system.id)
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Parsing Failed")


class RegistrySupplementalRetryRegressionTests(TestCase):
    def test_registry_supplemental_retry_settings_unchanged(self):
        self.assertEqual(registry_supplemental_task.max_retries, 120)
        self.assertEqual(registry_supplemental_task.default_retry_delay, 15)

    @patch("processor.tasks.process_parser_task.delay")
    def test_registry_supplemental_reuses_precreated_pending_row(self, mock_delay):
        org = Organization.objects.create(name="RegOrg", folder_path="RegOrg")
        system = System.objects.create(
            organization=org,
            name="REG-HOST",
            os="Windows",
            folder_path="REG-HOST",
            status="Parsing Files",
        )
        primary_path = "/data/raw/config/SYSTEM"
        backup_path = "/data/raw/config/RegBack/SYSTEM"
        primary = ProcessedFile.objects.create(
            system=system,
            file_name="SYSTEM",
            file_path=primary_path,
            file_type="registry",
            parser_name="registry",
            status="COMPLETED",
            records_processed=0,
        )
        pending = ProcessedFile.objects.create(
            system=system,
            file_name="SYSTEM",
            file_path=backup_path,
            file_type="registry",
            parser_name="registry",
            status="PENDING",
            started_at=None,
        )
        mock_delay.return_value.id = "backup-task"

        registry_supplemental_task.run(
            system.id,
            primary.id,
            [
                {
                    "full_path": backup_path,
                    "hive_source": "regback",
                    "parser": "registry",
                    "parser_params": "",
                }
            ],
            "/data/raw",
        )

        self.assertEqual(
            ProcessedFile.objects.filter(system=system, file_path=backup_path).count(),
            1,
        )
        pending.refresh_from_db()
        self.assertEqual(pending.status, "PENDING")
        mock_delay.assert_called_once()
        options = mock_delay.call_args.args[4]
        self.assertEqual(options["processed_file_id"], pending.id)

    @patch("processor.tasks.process_parser_task.delay")
    def test_fallback_mode_dispatches_all_registry_backups(self, mock_delay):
        """When primary indexes 0 records, try every RegBack/.OLD copy — not only the first."""
        mock_delay.return_value.id = "task-reg"
        org = Organization.objects.create(name="RegOrg", folder_path="RegOrg")
        system = System.objects.create(
            organization=org,
            name="HOST-A",
            os="Windows",
            folder_path="HOST-A",
            status="Parsing Files",
        )
        primary = ProcessedFile.objects.create(
            system=system,
            file_name="SOFTWARE",
            file_path="/data/raw/config/SOFTWARE",
            file_type="registry",
            parser_name="registry",
            status="COMPLETED",
            records_processed=0,
        )
        backups = [
            {
                "full_path": "/data/raw/config/RegBack/SOFTWARE",
                "hive_source": "regback",
                "parser": "registry",
            },
            {
                "full_path": "/data/raw/config/SOFTWARE.OLD",
                "hive_source": "old",
                "parser": "registry",
            },
        ]
        result = registry_supplemental_task.run(
            system.id,
            primary.id,
            backups,
            "/data/raw",
        )
        self.assertTrue(result["fallback_mode"])
        self.assertEqual(len(result["dispatched_tasks"]), 2)
        self.assertEqual(mock_delay.call_count, 2)
        pending_paths = list(
            ProcessedFile.objects.filter(system=system, status="PENDING").values_list(
                "file_path", flat=True
            )
        )
        self.assertEqual(
            sorted(pending_paths),
            sorted(backup["full_path"] for backup in backups),
        )


class CeleryBeatScheduleTests(TestCase):
    def test_reconcile_stale_parsing_beat_entry_registered(self):
        from file_processor.celery import app

        schedule = app.conf.beat_schedule
        self.assertIn("reconcile-stale-parsing-periodic", schedule)
        entry = schedule["reconcile-stale-parsing-periodic"]
        self.assertEqual(entry["task"], "processor.tasks.reconcile_stale_parsing_all_systems")
        self.assertEqual(entry["schedule"], 60.0)


class ReconcileStaleParsingAllSystemsTests(TestCase):
    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_beat_task_reclaims_quiet_rows(self, mock_enqueue):
        from datetime import timedelta

        from django.utils import timezone

        from processor.tasks import reconcile_stale_parsing_all_systems

        mock_enqueue.return_value = "task-id"
        org = Organization.objects.create(name="BeatOrg", folder_path="BeatOrg")
        system = System.objects.create(
            organization=org,
            name="BEAT-HOST",
            os="Windows",
            folder_path="BEAT-HOST",
            status="Parsing Files",
        )
        stale = ProcessedFile.objects.create(
            system=system,
            file_name="stale.evtx",
            file_path="/data/stale.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(minutes=5),
            heartbeat_at=timezone.now() - timedelta(minutes=5),
        )
        updated = reconcile_stale_parsing_all_systems()
        self.assertGreaterEqual(updated, 1)
        mock_enqueue.assert_called()

    def test_beat_task_poisons_exhausted_stranded_rows(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import (
            STALE_PARSING_MESSAGE,
            STRANDED_RECLAIM_LIMIT,
        )
        from processor.tasks import reconcile_stale_parsing_all_systems

        org = Organization.objects.create(name="PoisonOrg", folder_path="PoisonOrg")
        system = System.objects.create(
            organization=org,
            name="POISON-HOST",
            os="Windows",
            folder_path="POISON-HOST",
            status="Parsing Files",
        )
        stale = ProcessedFile.objects.create(
            system=system,
            file_name="stale.evtx",
            file_path="/data/stale.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
            parse_attempts=STRANDED_RECLAIM_LIMIT,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(hours=2),
            heartbeat_at=timezone.now() - timedelta(hours=2),
        )
        reconcile_stale_parsing_all_systems()
        stale.refresh_from_db()
        self.assertEqual(stale.status, "FAILED")
        self.assertIn(STALE_PARSING_MESSAGE, stale.error_message or "")

    def test_beat_task_reconciles_system_without_incomplete_rows(self):
        from processor.tasks import reconcile_stale_parsing_all_systems

        org = Organization.objects.create(name="StuckOrg", folder_path="StuckOrg")
        system = System.objects.create(
            organization=org,
            name="STUCK-HOST",
            os="Windows",
            folder_path="STUCK-HOST",
            status="Parsing in Progress",
        )
        ProcessedFile.objects.create(
            system=system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        updated = reconcile_stale_parsing_all_systems()
        system.refresh_from_db()
        self.assertEqual(system.status, "Ready for Analysis")
        self.assertEqual(updated, 0)


class ReconcileStalePendingBeatTests(TestCase):
    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_beat_task_reclaims_quiet_pending_rows(self, mock_enqueue):
        from datetime import timedelta

        from django.utils import timezone

        from processor.tasks import reconcile_stale_parsing_all_systems

        mock_enqueue.return_value = "task-id"
        org = Organization.objects.create(name="PendingBeatOrg", folder_path="PendingBeatOrg")
        system = System.objects.create(
            organization=org,
            name="PENDING-BEAT-HOST",
            os="Windows",
            folder_path="PENDING-BEAT-HOST",
            status="Parsing Files",
        )
        stale = ProcessedFile.objects.create(
            system=system,
            file_name="queued.evtx",
            file_path="/data/queued.evtx",
            file_type="evtx",
            status="PENDING",
            parser_name="evtx",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(minutes=5),
            heartbeat_at=timezone.now() - timedelta(minutes=5),
        )
        updated = reconcile_stale_parsing_all_systems()
        self.assertGreaterEqual(updated, 1)
        mock_enqueue.assert_called()


class ProcessParserTaskKpiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )

    @patch("processor.tasks.process_parser_task.apply_async")
    def test_ac_008_dispatch_sets_acquisition_job_id(self, mock_apply):
        from processor.models import AcquisitionJob
        from processor.tasks import _dispatch_parser_task

        mock_apply.return_value.id = "task-kpi"
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_EDR,
            status=AcquisitionJob.STATUS_COMPLETE,
        )
        file_path = "/data/contoso/WS-01/raw/$MFT"
        _dispatch_parser_task(
            self.system,
            {
                "full_path": file_path,
                "scanner": "mft",
                "file_type": "mft",
                "parser_info": {"parser": "mft2es", "parser_params": ""},
            },
            acquisition_job=job,
        )
        processed_file = ProcessedFile.objects.get(file_path=file_path, parser_name="mft2es")
        self.assertEqual(processed_file.acquisition_job_id, job.id)
        self.assertEqual(processed_file.status, "PENDING")
        self.assertIsNotNone(processed_file.started_at)

    @patch("processor.tasks.process_parser_task.apply_async")
    def test_dispatch_enqueue_failure_marks_processed_file_failed(self, mock_apply):
        mock_apply.side_effect = ConnectionError("broker down")
        with self.assertRaises(ConnectionError):
            _dispatch_parser_task(
                self.system,
                {
                    "full_path": "/data/contoso/WS-01/raw/$MFT",
                    "scanner": "mft",
                    "file_type": "mft",
                    "parser_info": {"parser": "mft2es", "parser_params": ""},
                },
            )
        processed_file = ProcessedFile.objects.get(
            file_path="/data/contoso/WS-01/raw/$MFT",
            parser_name="mft2es",
        )
        self.assertEqual(processed_file.status, "FAILED")
        self.assertEqual(processed_file.error_message, ENQUEUE_PARSER_FAILURE_MESSAGE)
        self.assertIsNotNone(processed_file.completed_at)

    @patch("processor.tasks.process_parser_task.apply_async")
    def test_retry_enqueue_failure_marks_processed_file_failed(self, mock_apply):
        mock_apply.side_effect = ConnectionError("broker down")
        processed_file = ProcessedFile.objects.create(
            system=self.system,
            file_name="Security.evtx",
            file_path="/data/contoso/WS-01/raw/Security.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="FAILED",
            error_message="previous failure",
        )
        with self.assertRaises(ConnectionError):
            enqueue_parser_for_processed_file(processed_file)
        processed_file.refresh_from_db()
        self.assertEqual(processed_file.status, "FAILED")
        self.assertEqual(processed_file.error_message, ENQUEUE_PARSER_FAILURE_MESSAGE)

    def test_ac_009_duration_excludes_queue_wait(self):
        import tempfile
        from datetime import timedelta

        from django.utils import timezone

        from processor.tasks import _mark_processed_file_terminal, _size_bytes_at_worker_start

        handle = tempfile.NamedTemporaryFile(delete=False)
        try:
            handle.write(b"x" * 64)
            handle.close()
            enqueue_at = timezone.now()
            start_at = enqueue_at + timedelta(seconds=90)
            end_at = start_at + timedelta(seconds=30)
            processed_file = ProcessedFile.objects.create(
                system=self.system,
                file_name="$MFT",
                file_path=handle.name,
                file_type="mft",
                parser_name="usn",
                status="PENDING",
                started_at=None,
            )
            self.assertIsNone(processed_file.started_at)

            processed_file.status = "PARSING"
            processed_file.started_at = start_at
            processed_file.size_bytes = _size_bytes_at_worker_start(handle.name, processed_file)
            processed_file.save(update_fields=["status", "started_at", "size_bytes"])

            processed_file.status = "COMPLETED"
            processed_file.records_processed = 10
            with patch("processor.tasks.timezone.now", return_value=end_at):
                _mark_processed_file_terminal(processed_file)
            processed_file.save()
            processed_file.refresh_from_db()
            self.assertEqual(processed_file.started_at, start_at)
            self.assertEqual(processed_file.duration_ms, 30000)
            self.assertNotEqual(processed_file.duration_ms, 120000)
            self.assertEqual(processed_file.size_bytes, 64)
        finally:
            os.unlink(handle.name)


class EnqueueParserForProcessedFileTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )

    @patch("processor.tasks.process_parser_task.delay")
    def test_enqueue_clears_stale_record_counters(self, mock_delay):
        mock_delay.return_value.id = "task-retry"
        processed_file = ProcessedFile.objects.create(
            system=self.system,
            file_name="$LogFile",
            file_path="/data/contoso/WS-01/raw/$LogFile",
            file_type="logfile",
            parser_name="logfile2es",
            status="FAILED",
            records_processed=5000,
            failed_records=12,
            error_message="previous failure",
        )
        enqueue_parser_for_processed_file(processed_file)
        processed_file.refresh_from_db()
        self.assertEqual(processed_file.status, "PENDING")
        self.assertEqual(processed_file.records_processed, 0)
        self.assertEqual(processed_file.failed_records, 0)
        self.assertIsNone(processed_file.error_message)


class IngestQueueRoutingTests(TestCase):
    def test_download_and_extract_tasks_use_ingest_queue(self):
        from django.conf import settings

        from processor.tasks import (
            extract_and_enrich_system_task,
            extract_files_task,
            ingest_from_cloud_task,
            process_parser_task,
        )

        self.assertEqual(ingest_from_cloud_task.queue, "ingest")
        self.assertEqual(extract_and_enrich_system_task.queue, "ingest")
        self.assertEqual(extract_files_task.queue, "ingest")
        self.assertNotEqual(getattr(process_parser_task, "queue", None), "ingest")
        for name in (
            "processor.tasks.ingest_from_cloud_task",
            "processor.tasks.extract_and_enrich_system_task",
            "processor.tasks.extract_files_task",
        ):
            self.assertEqual(settings.CELERY_TASK_ROUTES[name]["queue"], "ingest")

    def test_legacy_upload_extract_keeps_registered_name(self):
        from processor.tasks import extract_uploaded_zip

        self.assertEqual(extract_uploaded_zip.name, "processor.views.extract_files")
        self.assertIsNone(getattr(extract_uploaded_zip, "queue", None))

    def test_finalize_offline_evidence_routed_to_ingest(self):
        from django.conf import settings

        from processor.tasks import finalize_offline_evidence_task

        self.assertEqual(finalize_offline_evidence_task.queue, "ingest")
        self.assertEqual(
            settings.CELERY_TASK_ROUTES["processor.tasks.finalize_offline_evidence_task"]["queue"],
            "ingest",
        )


class PoisonPillAndLeaseClaimTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="PoisonGuardOrg", folder_path="PoisonGuardOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="PG-HOST",
            os="Windows",
            folder_path="PG-HOST",
            status="Parsing Files",
        )

    def test_process_parser_task_does_not_reject_on_worker_lost(self):
        self.assertIs(process_parser_task.reject_on_worker_lost, False)

    def test_beat_reconcile_entry_expires_before_next_tick(self):
        from file_processor.celery import app

        entry = app.conf.beat_schedule["reconcile-stale-parsing-periodic"]
        self.assertLess(entry["options"]["expires"], entry["schedule"])

    @patch("processor.tasks.importlib.import_module")
    def test_failed_and_quarantined_rows_are_skipped(self, mock_import):
        for status, quarantined in (("FAILED", False), ("PENDING", True)):
            pf = ProcessedFile.objects.create(
                system=self.system,
                file_name="u_ex.log",
                file_path=f"/data/raw/{status}_{quarantined}.log",
                file_type="iis",
                parser_name="iis2es",
                status=status,
                quarantined=quarantined,
                parse_generation=2,
            )
            result = process_parser_task.run(
                pf.file_path,
                pf.parser_name,
                "",
                self.system.id,
                {"processed_file_id": pf.id, "parse_generation": 2},
            )
            self.assertTrue(result["parsed_data"]["skipped"])
        mock_import.assert_not_called()

    @patch("processor.tasks.importlib.import_module")
    def test_duplicate_generation_while_already_parsing_is_skipped(self, mock_import):
        pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="u_ex.log",
            file_path="/data/raw/u_ex.log",
            file_type="iis",
            parser_name="iis2es",
            status="PARSING",
            parse_generation=5,
        )
        result = process_parser_task.run(
            pf.file_path,
            pf.parser_name,
            "",
            self.system.id,
            {"processed_file_id": pf.id, "parse_generation": 5},
        )
        mock_import.assert_not_called()
        self.assertTrue(result["parsed_data"]["skipped"])

    def test_poison_exhausted_row_quarantines_and_bumps_generation(self):
        from datetime import timedelta

        from django.utils import timezone

        from processor.acquisition_parse_summary import STRANDED_RECLAIM_LIMIT
        from processor.tasks import reconcile_stale_parsing_all_systems

        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="huge.log",
            file_path="/data/huge.log",
            file_type="iis",
            status="PARSING",
            parser_name="iis2es",
            parse_attempts=STRANDED_RECLAIM_LIMIT,
            parse_generation=4,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=timezone.now() - timedelta(hours=1),
            heartbeat_at=timezone.now() - timedelta(hours=1),
        )
        reconcile_stale_parsing_all_systems()
        stale.refresh_from_db()
        self.assertEqual(stale.status, "FAILED")
        self.assertTrue(stale.quarantined)
        self.assertEqual(stale.parse_generation, 5)
