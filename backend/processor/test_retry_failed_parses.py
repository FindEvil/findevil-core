"""Tests for retry_failed_parses management command."""

from datetime import timedelta
from io import StringIO
from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone

from processor.acquisition_parse_summary import _stale_parsing_cutoff
from processor.models import Organization, ProcessedFile, System


class RetryFailedParsesCommandTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="RetryOrg", folder_path="RetryOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="RETRY-HOST",
            os="Windows",
            folder_path="RETRY-HOST",
        )

    def test_dry_run_lists_failed_rows(self):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="fail.evtx",
            file_path="/data/fail.evtx",
            file_type="evtx",
            status="FAILED",
            parser_name="evtx",
            error_message="boom",
        )
        out = StringIO()
        call_command(
            "retry_failed_parses",
            "--system-id",
            str(self.system.id),
            "--dry-run",
            stdout=out,
        )
        output = out.getvalue()
        self.assertIn("re-queued=1", output)
        self.assertIn("would re-queue", output)

    @patch("processor.management.commands.retry_failed_parses.enqueue_parser_for_processed_file")
    def test_requeues_failed_rows(self, mock_enqueue):
        mock_enqueue.return_value = "celery-task-id"
        pf = ProcessedFile.objects.create(
            system=self.system,
            file_name="fail.evtx",
            file_path="/data/fail.evtx",
            file_type="evtx",
            status="FAILED",
            parser_name="evtx",
            error_message="boom",
        )
        out = StringIO()
        call_command("retry_failed_parses", "--system-id", str(self.system.id), stdout=out)
        mock_enqueue.assert_called_once_with(pf)
        self.assertIn("re-queued=1", out.getvalue())

    @patch("processor.management.commands.retry_failed_parses.enqueue_parser_for_processed_file")
    def test_skips_active_parsing(self, mock_enqueue):
        active = ProcessedFile.objects.create(
            system=self.system,
            file_name="active.evtx",
            file_path="/data/active.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
        )
        ProcessedFile.objects.filter(pk=active.pk).update(started_at=timezone.now())
        out = StringIO()
        call_command("retry_failed_parses", "--system-id", str(self.system.id), stdout=out)
        mock_enqueue.assert_not_called()
        self.assertIn("skipped_parsing_active=1", out.getvalue())

    @patch("processor.management.commands.retry_failed_parses.enqueue_parser_for_processed_file")
    def test_skips_pending_queued_rows(self, mock_enqueue):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="queued.evtx",
            file_path="/data/queued.evtx",
            file_type="evtx",
            status="PENDING",
            parser_name="evtx",
            started_at=None,
        )
        out = StringIO()
        call_command("retry_failed_parses", "--system-id", str(self.system.id), stdout=out)
        mock_enqueue.assert_not_called()
        self.assertIn("skipped_parsing_active=1", out.getvalue())

    @patch("processor.management.commands.retry_failed_parses.enqueue_parser_for_processed_file")
    def test_skips_completed_by_default(self, mock_enqueue):
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        out = StringIO()
        call_command("retry_failed_parses", "--system-id", str(self.system.id), stdout=out)
        mock_enqueue.assert_not_called()
        self.assertIn("skipped_completed=1", out.getvalue())

    @patch("processor.management.commands.retry_failed_parses.enqueue_parser_for_processed_file")
    def test_include_completed_flag(self, mock_enqueue):
        mock_enqueue.return_value = "task-id"
        ProcessedFile.objects.create(
            system=self.system,
            file_name="done.evtx",
            file_path="/data/done.evtx",
            file_type="evtx",
            status="COMPLETED",
            parser_name="evtx",
        )
        out = StringIO()
        call_command(
            "retry_failed_parses",
            "--system-id",
            str(self.system.id),
            "--include-completed",
            stdout=out,
        )
        mock_enqueue.assert_called_once()
        self.assertIn("re-queued=1", out.getvalue())

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_stale_parsing_reconciled_then_requeued(self, mock_enqueue):
        mock_enqueue.return_value = "task-id"
        stale = ProcessedFile.objects.create(
            system=self.system,
            file_name="stale.evtx",
            file_path="/data/stale.evtx",
            file_type="evtx",
            status="PARSING",
            parser_name="evtx",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=stale.pk).update(
            started_at=_stale_parsing_cutoff() - timedelta(minutes=5),
            heartbeat_at=_stale_parsing_cutoff() - timedelta(minutes=5),
        )
        out = StringIO()
        call_command("retry_failed_parses", "--system-id", str(self.system.id), stdout=out)
        mock_enqueue.assert_called()
