"""Unit tests for scripts/check_no_client_evidence.py (no real evidence I/O)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_no_client_evidence import (
    MAX_BYTES,
    check_paths,
    classify_path,
    is_allowlisted,
)


class ClassifyPathTests(unittest.TestCase):
    def test_glimmer_always_banned_even_under_fixtures(self):
        self.assertIsNotNone(classify_path("tests/fixtures/Glimmer.zip"))
        self.assertIsNotNone(classify_path("frontend/findevilanalyzer/e2e/fixtures/Glimmer.zip"))
        self.assertIsNotNone(classify_path("Glimmer.zip"))

    def test_evidence_outside_allowlist_banned(self):
        self.assertIsNotNone(classify_path("uploads/disk.E01"))
        self.assertIsNotNone(classify_path("case/Security.evtx"))
        self.assertIsNotNone(classify_path("scratch/$MFT"))
        self.assertIsNotNone(classify_path("scratch/MFT"))
        self.assertIsNotNone(classify_path("mem/host.vmem"))
        self.assertIsNotNone(classify_path("disk.vhdx"))

    def test_allowlisted_fixtures_ok(self):
        self.assertIsNone(
            classify_path(
                "experiments/rust-parsers/fe-evtx/tests/fixtures/fuzz_stack_overflow_nested_bxml.raw"
            )
        )
        self.assertIsNone(
            classify_path("experiments/rust-parsers/fuzz/corpus/fe_mft_fuzz/synthetic.mft")
        )
        self.assertIsNone(
            classify_path("backend/processor/parsers/usnjrnl/samples/public_mft_usn_pair/MFT")
        )
        self.assertIsNone(
            classify_path("backend/processor/testdata/routing_golden/memory_disk.img")
        )
        self.assertIsNone(
            classify_path("frontend/findevilanalyzer/e2e/fixtures/public-evtx-mft.zip")
        )
        self.assertIsNone(
            classify_path("frontend/findevilanalyzer/e2e/fixtures/tiny-collection.zip")
        )

    def test_allowlist_helper(self):
        self.assertTrue(is_allowlisted("tests/fixtures/synthetic/x.evtx"))
        self.assertFalse(is_allowlisted("tmp/x.evtx"))


class SizeGateTests(unittest.TestCase):
    def test_oversized_tracked_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "docs/big.bin"
            full = root / rel
            full.parent.mkdir(parents=True)
            full.write_bytes(b"x" * (MAX_BYTES + 1))
            violations = check_paths([rel], repo=root, max_bytes=MAX_BYTES)
            self.assertEqual(len(violations), 1)
            self.assertIn(rel, violations[0])

    def test_small_non_evidence_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "README.md"
            (root / rel).write_text("ok\n", encoding="utf-8")
            self.assertEqual(check_paths([rel], repo=root), [])


if __name__ == "__main__":
    unittest.main()
