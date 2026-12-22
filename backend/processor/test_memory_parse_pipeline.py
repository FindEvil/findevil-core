"""Memory parse failures, reclaim, and host readiness (#517)."""

from __future__ import annotations

import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from processor.acquisition_parse_summary import (
    incomplete_parse_count_for_system,
    reclaim_stranded_parses_for_system,
    reconcile_stale_parsing_files_for_system,
    reconcile_system_parsing_terminal_state,
)
from processor.memory.constants import (
    MEMORY_PARSER_NAME,
    memory_engine_max_parse_attempts,
)
from processor.memory.reclaim import memory_failure_retryable
from processor.memory_engine.errors import MemoryEngineCrash, MemoryEngineError
from processor.models import Organization, ProcessedFile, System
from processor.parsers.memory.memory2es import MemoryParser
from processor.tasks import _celery_dispatch_options


class MemoryCeleryRoutingTests(unittest.TestCase):
    def test_memory_parser_uses_memory_queue(self) -> None:
        opts = _celery_dispatch_options(MEMORY_PARSER_NAME)
        self.assertEqual(opts.get("queue"), "memory")
        self.assertIn("time_limit", opts)


class MemoryParserFailureTests(TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.image = Path(self.tmp) / "bad.raw"
        self.image.write_bytes(b"\x00" * 8192)

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    def test_truncated_message_non_retryable(self, mock_run) -> None:
        mock_run.side_effect = MemoryEngineError(
            "Memory image is too small or truncated to analyze",
            category="unsupported",
        )
        result = MemoryParser().parse(self.image, Path(self.tmp))
        self.assertFalse(result.success)
        self.assertIn("truncated", (result.error or "").lower())

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    def test_offline_symbols_message(self, mock_run) -> None:
        mock_run.side_effect = MemoryEngineError(
            "Offline symbol cache is empty at /var/cache",
            category="symbols",
        )
        result = MemoryParser().parse(self.image, Path(self.tmp))
        self.assertFalse(result.success)
        self.assertIn("symbol", (result.error or "").lower())

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    def test_oom_not_retryable(self, mock_run) -> None:
        mock_run.side_effect = MemoryEngineError(
            "Memory analysis exceeded the worker memory limit",
            category="oom",
        )
        result = MemoryParser().parse(self.image, Path(self.tmp))
        self.assertFalse(result.success)
        meta = result.parsed_data or {}
        self.assertEqual(meta.get("memory_category"), "oom")

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    def test_engine_crash_marked_retryable(self, mock_run) -> None:
        mock_run.side_effect = MemoryEngineCrash("segfault in vmm")
        result = MemoryParser().parse(self.image, Path(self.tmp))
        self.assertFalse(result.success)
        self.assertTrue((result.parsed_data or {}).get("retryable"))


class MemoryHostReadinessTests(TestCase):
    def setUp(self) -> None:
        self.org = Organization.objects.create(name="Acme", folder_path="acme")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing",
        )

    def test_memory_parse_does_not_block_ready(self) -> None:
        ProcessedFile.objects.create(
            system=self.system,
            file_name="mem.raw",
            file_path="/data/mem.raw",
            file_type="memory",
            parser_name=MEMORY_PARSER_NAME,
            status="PARSING",
        )
        ProcessedFile.objects.create(
            system=self.system,
            file_name="$MFT",
            file_path="/data/$MFT",
            file_type="mft",
            parser_name="mft2es",
            status="COMPLETED",
            records_processed=100,
        )
        self.assertEqual(incomplete_parse_count_for_system(self.system.id), 0)
        self.assertTrue(reconcile_system_parsing_terminal_state(self.system.id))
        self.system.refresh_from_db()
        self.assertEqual(self.system.status, "Ready for Analysis")


class MemoryReclaimTests(TestCase):
    def setUp(self) -> None:
        self.org = Organization.objects.create(name="Acme", folder_path="acme")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
        )

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_crash_reclaim_respects_budget(self, mock_enqueue) -> None:
        mock_enqueue.return_value = "tid"
        row = ProcessedFile.objects.create(
            system=self.system,
            file_name="mem.raw",
            file_path="/data/mem.raw",
            file_type="memory",
            parser_name=MEMORY_PARSER_NAME,
            status="FAILED",
            error_message="segfault",
            quarantined=False,
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=row.pk).update(
            completed_at=timezone.now() - timedelta(minutes=2),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)

        ProcessedFile.objects.filter(pk=row.pk).update(parse_attempts=2)
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 1)

        ProcessedFile.objects.filter(pk=row.pk).update(
            parse_attempts=memory_engine_max_parse_attempts(),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_quarantined_memory_failure_not_reclaimed(self, mock_enqueue) -> None:
        row = ProcessedFile.objects.create(
            system=self.system,
            file_name="mem.raw",
            file_path="/data/mem.raw",
            file_type="memory",
            parser_name=MEMORY_PARSER_NAME,
            status="FAILED",
            error_message="Unsupported or corrupt memory image",
            quarantined=True,
            error_class="parse",
            parse_attempts=1,
        )
        ProcessedFile.objects.filter(pk=row.pk).update(
            completed_at=timezone.now() - timedelta(minutes=2),
        )
        self.assertEqual(reclaim_stranded_parses_for_system(self.system.id), 0)
        mock_enqueue.assert_not_called()

    def test_oom_failure_not_reclaimed(self) -> None:
        row = ProcessedFile.objects.create(
            system=self.system,
            file_name="mem.raw",
            file_path="/data/mem.raw",
            file_type="memory",
            parser_name=MEMORY_PARSER_NAME,
            status="FAILED",
            error_message="Memory analysis exceeded the worker memory limit",
            error_class="oom",
            quarantined=True,
            parse_attempts=1,
        )
        self.assertFalse(memory_failure_retryable(row))

    @patch("processor.tasks.enqueue_parser_for_processed_file")
    def test_stale_memory_parsing_fails_at_attempt_cap(self, mock_enqueue) -> None:
        mock_enqueue.return_value = "tid"
        quiet = timezone.now() - timedelta(minutes=5)
        row = ProcessedFile.objects.create(
            system=self.system,
            file_name="mem.raw",
            file_path="/data/mem.raw",
            file_type="memory",
            parser_name=MEMORY_PARSER_NAME,
            status="PARSING",
            parse_attempts=memory_engine_max_parse_attempts(),
            started_at=quiet,
            heartbeat_at=quiet,
        )
        updated = reconcile_stale_parsing_files_for_system(self.system.id)
        self.assertEqual(updated, 1)
        row.refresh_from_db()
        self.assertEqual(row.status, "FAILED")
        mock_enqueue.assert_not_called()


class MemoryOfflineSymbolsTests(TestCase):
    @override_settings(MEMPROCFS_ONLINE_SYMBOLS=False, MEMPROCFS_SYMBOL_CACHE_DIR="")
    @patch("processor.memory_engine.runner._engine_home")
    def test_missing_info_db_fails_closed(self, mock_home) -> None:
        from processor.memory_engine.runner import probe_memory_image

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            mock_home.return_value = home
            device = home / "x.raw"
            device.write_bytes(b"\x00" * 8192)
            with self.assertRaises(MemoryEngineError) as ctx:
                probe_memory_image(device)
            self.assertIn("info.db", str(ctx.exception))
