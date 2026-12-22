"""Reclaim stranded Parses from Postgres (heartbeat quiet, retry budget)."""

from datetime import timedelta
from unittest.mock import patch

from django.test import TestCase
from django.utils import timezone

from processor.acquisition_parse_summary import (
    PARSE_ERROR_RETRY_LIMIT,
    STALE_PARSING_MESSAGE,
    reclaim_stranded_parses_for_system,
)
from processor.models import Organization, ProcessedFile, System
from processor.parsers.mft.mft2es import mft_document_id


class ParseReclaimTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="acme")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
        )

    def _file(self, **kwargs):
        defaults = {
            "system": self.system,
            "file_name": "$MFT",
            "file_path": "/data/acme/WS-01/raw/$MFT",
            "file_type": "mft",
            "parser_name": "mft2es",
            "status": "PARSING",
            "parse_attempts": 1,
        }
        defaults.update(kwargs)
        return ProcessedFile.objects.create(**defaults)

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_reclaims_quiet_parsing_row(self, mock_enqueue):
        mock_enqueue.return_value = "task-id"
        row = self._file()
        quiet = timezone.now() - timedelta(minutes=5)
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=quiet,
            heartbeat_at=quiet,
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)
        mock_enqueue.assert_called_once()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_skips_fresh_heartbeat(self, mock_enqueue):
        row = self._file()
        now = timezone.now()
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=now - timedelta(minutes=30),
            heartbeat_at=now,
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)
        mock_enqueue.assert_not_called()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_reclaims_recent_parser_error_under_budget(self, mock_enqueue):
        mock_enqueue.return_value = "task-id"
        row = self._file(
            status="FAILED",
            error_message="fe-mft failed: boom",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=timezone.now() - timedelta(minutes=3),
            completed_at=timezone.now() - timedelta(minutes=2),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)
        mock_enqueue.assert_called_once()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_does_not_reclaim_parser_error_over_budget(self, mock_enqueue):
        row = self._file(
            status="FAILED",
            error_message="fe-mft failed: boom",
            parse_attempts=PARSE_ERROR_RETRY_LIMIT,
        )
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=timezone.now() - timedelta(minutes=3),
            completed_at=timezone.now() - timedelta(minutes=2),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)
        mock_enqueue.assert_not_called()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_reclaims_recent_stale_failed(self, mock_enqueue):
        mock_enqueue.return_value = "task-id"
        row = self._file(
            status="FAILED",
            error_message=STALE_PARSING_MESSAGE,
            parse_attempts=2,
        )
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=timezone.now() - timedelta(minutes=10),
            completed_at=timezone.now() - timedelta(minutes=8),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)
        mock_enqueue.assert_called_once()

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_host_read_reconcile_does_not_enqueue(self, mock_enqueue):
        from processor.acquisition_parse_summary import reconcile_parsing_state_for_system

        row = self._file()
        quiet = timezone.now() - timedelta(minutes=5)
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=quiet,
            heartbeat_at=quiet,
        )
        reconcile_parsing_state_for_system(self.system.id, reclaim=False)
        mock_enqueue.assert_not_called()

    @patch(
        "processor.tasks.enqueue_parser_for_processed_file",
        side_effect=RuntimeError("broker down"),
    )
    def test_reclaim_continues_when_enqueue_raises(self, _mock_enqueue):
        row = self._file()
        quiet = timezone.now() - timedelta(minutes=5)
        ProcessedFile.objects.filter(pk=row.pk).update(
            started_at=quiet,
            heartbeat_at=quiet,
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_stranded_reclaim_limit_bounded_and_busy_queue_skips_pending(self, mock_enqueue):
        from processor.acquisition_parse_summary import (
            PENDING_MAX_WAIT_SECONDS,
            STRANDED_RECLAIM_LIMIT,
        )

        self.assertLessEqual(STRANDED_RECLAIM_LIMIT, 5)
        now = timezone.now()
        active_worker = self._file(file_path="/data/acme/WS-01/raw/active.evtx", status="PARSING")
        ProcessedFile.objects.filter(pk=active_worker.pk).update(
            started_at=now - timedelta(minutes=2),
            heartbeat_at=now,
        )
        queued = self._file(file_path="/data/acme/WS-01/raw/queued.evtx", status="PENDING")
        ProcessedFile.objects.filter(pk=queued.pk).update(
            started_at=now - timedelta(minutes=5),
            heartbeat_at=now - timedelta(minutes=5),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)
        mock_enqueue.assert_not_called()

        # Once wait exceeds PENDING_MAX_WAIT_SECONDS, reclaim is allowed.
        ProcessedFile.objects.filter(pk=queued.pk).update(
            started_at=now - timedelta(seconds=PENDING_MAX_WAIT_SECONDS + 60),
            heartbeat_at=now - timedelta(seconds=PENDING_MAX_WAIT_SECONDS + 60),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)
        mock_enqueue.assert_called_once()


class MftDocumentIdTests(TestCase):
    def test_ids_are_stable_and_include_ads_discriminator(self):
        parent = {
            "time": 1700000000000,
            "activity_id": 1,
            "unmapped": {"reference_number": "100-1", "is_ads": False},
        }
        ads = {
            "time": 1700000000000,
            "activity_id": 1,
            "unmapped": {
                "reference_number": "100-1",
                "is_ads": True,
                "stream_name": "Zone.Identifier",
            },
        }
        a = mft_document_id("acme", "WS-01", parent)
        b = mft_document_id("acme", "WS-01", parent)
        c = mft_document_id("acme", "WS-01", ads)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertTrue(a.startswith("acme|WS-01|100-1|"))
