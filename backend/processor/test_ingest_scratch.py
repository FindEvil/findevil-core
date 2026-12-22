"""Tests for disk-backed ingest scratch helpers."""

from __future__ import annotations

import tempfile
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from processor.offline_ingest import (
    clear_ingest_worker_attempts,
    format_ingest_error,
    record_ingest_worker_attempt,
)
from processor.storage_backends.scratch import (
    IngestScratchError,
    assert_ingest_scratch_capacity,
    required_archive_scratch_bytes,
)


@override_settings(INGEST_SCRATCH_MIN_FREE_BYTES=100)
class IngestScratchCapacityTests(SimpleTestCase):
    def test_required_scratch_doubles_archive_size(self) -> None:
        self.assertEqual(required_archive_scratch_bytes(500), 1000)

    def test_assert_ignores_unknown_size(self) -> None:
        assert_ingest_scratch_capacity(None)
        assert_ingest_scratch_capacity(0)

    def test_assert_refuses_when_free_too_small(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            with patch(
                "processor.storage_backends.scratch.free_scratch_bytes",
                return_value=50,
            ):
                with self.assertRaises(IngestScratchError) as ctx:
                    assert_ingest_scratch_capacity(100, scratch_root=scratch)
                self.assertEqual(ctx.exception.code, "disk_full")
                self.assertEqual(
                    format_ingest_error(ctx.exception),
                    ("disk_full", "Not enough temporary disk space to extract this archive."),
                )

    def test_assert_allows_when_free_large_enough(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            with patch(
                "processor.storage_backends.scratch.free_scratch_bytes",
                return_value=10_000,
            ):
                assert_ingest_scratch_capacity(100, scratch_root=scratch)


@override_settings(INGEST_MAX_WORKER_ATTEMPTS=3, INGEST_ATTEMPT_TTL_SECONDS=60)
class IngestWorkerAttemptTests(SimpleTestCase):
    def tearDown(self) -> None:
        clear_ingest_worker_attempts(99)

    def test_record_increments_and_clear_resets(self) -> None:
        self.assertEqual(record_ingest_worker_attempt(99), 1)
        self.assertEqual(record_ingest_worker_attempt(99), 2)
        clear_ingest_worker_attempts(99)
        self.assertEqual(record_ingest_worker_attempt(99), 1)


class FailCloudIngestTests(SimpleTestCase):
    def test_runtime_error_maps_worker_lost_message(self) -> None:
        exc = RuntimeError("Ingest workers restarted repeatedly while processing this archive.")
        self.assertEqual(
            format_ingest_error(exc)[0],
            "ingest_worker_lost",
        )
