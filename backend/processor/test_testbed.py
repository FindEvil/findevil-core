"""Unit tests for the local parser testbed (#320). Synthetic fixtures only."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.file_type_detector import route_file
from processor.testbed import SCHEMA_VERSION, SPEED_REGRESSION_THRESHOLD
from processor.testbed.baseline import (
    baseline_path,
    clear_baseline,
    corpus_fingerprint,
    is_successful_run,
    save_baseline,
    select_comparison_ref,
    select_previous_run_ref,
)
from processor.testbed.cores import (
    cores_for_parser,
    parse_cores_spec,
    parser_parallel_mode,
    skipped_cores_for_parser,
)
from processor.testbed.diff import build_diff
from processor.testbed.dry_es import DryElasticsearch, DryEsUnimplementedError
from processor.testbed.hash_id import file_id_for_bytes, load_or_create_salt
from processor.testbed.inventory import CorpusItem, inventory_corpus
from processor.testbed.leak_check import LeakCheckError, leak_check
from processor.testbed.mft_amplifier import (
    TARGET_50_MIB,
    amplify_mft_bytes,
    detect_stride,
    ensure_amplified_mft,
    load_public_e2e_mft,
    sha256_bytes,
)
from processor.testbed.mft_backends import (
    MFT_CSV_PARSER,
    expand_testbed_parsers,
    registry_parser_name,
)
from processor.testbed.pipeline import run_testbed
from processor.testbed.runner import _safe_token, run_one
from processor.testbed.sanitize import (
    cluster_description,
    is_allowed_cluster_description,
    sanitize_failure_text,
    structural_notes_from_exception,
)
from processor.testbed.schema_validate import load_schema
from processor.testbed.scorecard import render_scorecard
from processor.testbed.stats import build_clusters, build_speedups, build_summaries, percentile
from processor.testbed.types import implied_detected_type

REPO_ROOT = Path(__file__).resolve().parents[2]
GOLDEN_DIR = Path(__file__).resolve().parent / "testdata" / "routing_golden"
SYNTH_PREFETCH = REPO_ROOT / "tests" / "fixtures" / "synthetic" / "prefetch2es" / "not_prefetch.pf"


def _minimal_file_row(**overrides):
    row = {
        "file_id": "a" * 64,
        "size_bytes": 100,
        "detected_type": "prefetch",
        "parser": "prefetch2es",
        "routing_method": "signature",
        "status": "FAILED",
        "wall_time_ms": 10.0,
        "peak_rss_bytes": 1024,
        "records_out": 0,
        "failed_records": 0,
        "error_class": "parse",
        "failure_byte_offset": None,
        "structural_notes": ["exception=ValueError", "invalid header"],
        "cores": 1,
        "parallel_mode": "single_core_only",
        "timing_repeats": 3,
        "process_exit_code": None,
        "failure_detail": "",
        "sanitized_stderr_tail": "",
        "fe_skipped_empty": 0,
        "fe_bad_signature": 0,
        "fe_fixup_mismatches": 0,
        "legacy_stderr_error_count": 0,
    }
    row.update(overrides)
    return row


def _minimal_results(files=None, summaries=None, clusters=None, diff=None):
    files = files or [_minimal_file_row()]
    summaries = summaries if summaries is not None else build_summaries(files)
    clusters = clusters if clusters is not None else build_clusters(files)
    speedups = build_speedups(summaries)
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": "2026-12-11T00:00:00Z",
        "git_sha": "abc1234",
        "hash_algorithm": "hmac-sha256",
        "speed_regression_threshold": SPEED_REGRESSION_THRESHOLD,
        "machine_cores": 8,
        "core_counts": [1],
        "timing_repeats": 3,
        "warmup": True,
        "sink": "dry",
        "corpus_file_count": len(files),
        "files": files,
        "summaries": summaries,
        "speedups": speedups,
        "clusters": clusters,
        "skipped": [],
        "diff": diff,
    }


class TestbedSanitizeTests(SimpleTestCase):
    def test_strips_paths_from_notes(self):
        exc = ValueError("failed reading /Users/alice/Evidence/host.evtx at offset 42")
        notes = structural_notes_from_exception(exc)
        joined = " ".join(notes)
        self.assertNotIn("/Users/", joined)
        self.assertNotIn("Evidence", joined)
        self.assertNotIn("host.evtx", joined)
        self.assertTrue(any(n == "offset 42" for n in notes))
        self.assertTrue(any(n == "exception=ValueError" for n in notes))

    def test_never_copies_exception_message_into_notes(self):
        exc = ValueError("SECRET_EVIDENCE_STRING contoso\\alice bad header")
        notes = structural_notes_from_exception(exc)
        joined = " ".join(notes)
        self.assertNotIn("SECRET_EVIDENCE_STRING", joined)
        self.assertNotIn("alice", joined)
        self.assertNotIn("contoso", joined)
        for note in notes:
            self.assertTrue(
                note.startswith("exception=")
                or note
                in {
                    "truncated",
                    "corrupt",
                    "invalid header",
                    "invalid signature",
                    "unexpected eof",
                    "unsupported",
                    "timeout",
                }
                or note.startswith("offset ")
                or note.startswith("chunk ")
                or note.startswith("record ")
                or note.startswith("checksum"),
            )

    def test_cluster_description_is_allowlisted(self):
        desc = cluster_description(
            parser="evtx",
            error_class="parse",
            notes=["exception=ValueError", "checksum mismatch at chunk 14"],
        )
        self.assertTrue(is_allowed_cluster_description(desc))
        self.assertIn("evtx", desc)
        self.assertNotIn("\\", desc)
        self.assertNotIn("Traceback", desc)


class TestbedHashTests(SimpleTestCase):
    def test_salted_ids_stable_with_same_salt(self):
        salt = b"0123456789abcdef"
        a = file_id_for_bytes(b"hello", salt)
        b = file_id_for_bytes(b"hello", salt)
        c = file_id_for_bytes(b"hello", b"other-salt-other-salt!!")
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(len(a), 64)

    def test_load_or_create_salt_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = load_or_create_salt(root)
            second = load_or_create_salt(root)
            self.assertEqual(first, second)


class TestbedCoresTests(SimpleTestCase):
    def test_parse_cores_spec(self):
        self.assertEqual(parse_cores_spec("1,4", machine_cores=8), [1, 4])
        self.assertEqual(parse_cores_spec("1,all", machine_cores=8), [1, 8])
        self.assertEqual(parse_cores_spec("4,1,4", machine_cores=8), [1, 4])
        self.assertEqual(parse_cores_spec("16", machine_cores=8), [8])

    def test_single_core_only_skips_multi_pass(self):
        self.assertEqual(parser_parallel_mode("prefetch2es"), "single_core_only")
        self.assertEqual(parser_parallel_mode("evtx"), "multi")
        self.assertEqual(parser_parallel_mode("mft"), "multi")
        self.assertEqual(parser_parallel_mode("mft-csv"), "multi")
        self.assertEqual(parser_parallel_mode("mft2es"), "single_core_only")
        self.assertEqual(cores_for_parser("prefetch2es", [1, 4]), [1])
        self.assertEqual(cores_for_parser("prefetch2es", [4]), [])
        self.assertEqual(cores_for_parser("evtx", [1, 4]), [1, 4])
        self.assertEqual(cores_for_parser("mft", [1, 4]), [1, 4])
        self.assertEqual(cores_for_parser("mft-csv", [1, 4]), [1, 4])
        self.assertEqual(cores_for_parser("mft2es", [1, 4]), [1])
        self.assertEqual(cores_for_parser("mft2es", [4]), [])
        self.assertEqual(skipped_cores_for_parser("mft2es", [1, 4]), [4])
        self.assertEqual(skipped_cores_for_parser("mft", [1, 4]), [])
        self.assertEqual(skipped_cores_for_parser("mft-csv", [1, 4]), [])
        self.assertEqual(skipped_cores_for_parser("prefetch2es", [4]), [4])


class TestbedStatsTests(SimpleTestCase):
    def test_percentile_and_summaries(self):
        self.assertEqual(percentile([1, 2, 3, 4], 50), 2.5)
        files = [
            _minimal_file_row(
                file_id="b" * 64, status="COMPLETED", error_class="", structural_notes=[]
            ),
            _minimal_file_row(file_id="c" * 64, status="FAILED", wall_time_ms=20.0),
        ]
        summaries = build_summaries(files)
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["completed"], 1)
        self.assertEqual(summaries[0]["failed"], 1)
        self.assertEqual(summaries[0]["cores"], 1)
        self.assertEqual(summaries[0]["parallel_mode"], "single_core_only")

    def test_speedup_vs_1_core_for_multi(self):
        files = [
            _minimal_file_row(
                file_id="1" * 64,
                parser="evtx",
                detected_type="evtx",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=1,
                parallel_mode="multi",
                wall_time_ms=100.0,
            ),
            _minimal_file_row(
                file_id="1" * 64,
                parser="evtx",
                detected_type="evtx",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=4,
                parallel_mode="multi",
                wall_time_ms=40.0,
            ),
        ]
        summaries = build_summaries(files)
        by_cores = {s["cores"]: s for s in summaries}
        self.assertAlmostEqual(by_cores[4]["speedup_vs_1_core"], 2.5)
        speedups = build_speedups(summaries)
        self.assertEqual(len(speedups), 1)
        self.assertEqual(speedups[0]["cores"], 4)
        self.assertAlmostEqual(speedups[0]["speedup_vs_1_core"], 2.5)

    def test_clusters_group_same_signature(self):
        files = [
            _minimal_file_row(file_id="1" * 64),
            _minimal_file_row(file_id="2" * 64),
            _minimal_file_row(
                file_id="3" * 64,
                parser="evtx",
                detected_type="evtx",
                structural_notes=["exception=OSError"],
                error_class="io",
                parallel_mode="multi",
            ),
        ]
        clusters = build_clusters(files)
        self.assertGreaterEqual(len(clusters), 2)
        prefetch_cluster = next(c for c in clusters if c["parser"] == "prefetch2es")
        self.assertEqual(prefetch_cluster["file_count"], 2)
        self.assertEqual(len(prefetch_cluster["sample_file_ids"]), 2)


class TestbedDiffTests(SimpleTestCase):
    def test_speed_regression_at_twenty_percent(self):
        prev = {
            "generated_at": "2026-12-10T00:00:00Z",
            "summaries": [
                {
                    "detected_type": "prefetch",
                    "parser": "prefetch2es",
                    "cores": 1,
                    "parallel_mode": "single_core_only",
                    "file_count": 2,
                    "completed": 2,
                    "partial": 0,
                    "failed": 0,
                    "unsupported": 0,
                    "throughput_mib_s": 1.0,
                    "p50_wall_time_ms": 100.0,
                    "p95_wall_time_ms": 120.0,
                    "peak_rss_bytes": 1000,
                    "records_out": 10,
                    "top_error_classes": [],
                }
            ],
        }
        current = [
            {
                "detected_type": "prefetch",
                "parser": "prefetch2es",
                "cores": 1,
                "parallel_mode": "single_core_only",
                "file_count": 2,
                "completed": 2,
                "partial": 0,
                "failed": 0,
                "unsupported": 0,
                "throughput_mib_s": 0.7,
                "p50_wall_time_ms": 125.0,
                "p95_wall_time_ms": 140.0,
                "peak_rss_bytes": 1000,
                "records_out": 10,
                "top_error_classes": [],
            }
        ]
        diff = build_diff(current, prev, threshold=SPEED_REGRESSION_THRESHOLD)
        self.assertIsNotNone(diff)
        row = diff["parsers"][0]
        self.assertTrue(row["speed_regression"])
        self.assertEqual(row["verdict"], "worse")
        self.assertEqual(row["cores"], 1)
        self.assertGreater(row["p50_ratio"], 1.20)

    def test_speed_regression_is_per_core_count(self):
        prev = {
            "generated_at": "2026-12-10T00:00:00Z",
            "summaries": [
                {
                    "detected_type": "evtx",
                    "parser": "evtx",
                    "cores": 1,
                    "parallel_mode": "multi",
                    "file_count": 1,
                    "completed": 1,
                    "partial": 0,
                    "failed": 0,
                    "unsupported": 0,
                    "throughput_mib_s": 1.0,
                    "p50_wall_time_ms": 100.0,
                    "p95_wall_time_ms": 100.0,
                    "peak_rss_bytes": 1000,
                    "records_out": 1,
                    "top_error_classes": [],
                },
                {
                    "detected_type": "evtx",
                    "parser": "evtx",
                    "cores": 4,
                    "parallel_mode": "multi",
                    "file_count": 1,
                    "completed": 1,
                    "partial": 0,
                    "failed": 0,
                    "unsupported": 0,
                    "throughput_mib_s": 2.0,
                    "p50_wall_time_ms": 50.0,
                    "p95_wall_time_ms": 50.0,
                    "peak_rss_bytes": 1000,
                    "records_out": 1,
                    "top_error_classes": [],
                },
            ],
        }
        current = [
            {
                "detected_type": "evtx",
                "parser": "evtx",
                "cores": 1,
                "parallel_mode": "multi",
                "file_count": 1,
                "completed": 1,
                "partial": 0,
                "failed": 0,
                "unsupported": 0,
                "throughput_mib_s": 1.0,
                "p50_wall_time_ms": 105.0,  # ~5% slower — not a regression
                "p95_wall_time_ms": 105.0,
                "peak_rss_bytes": 1000,
                "records_out": 1,
                "top_error_classes": [],
            },
            {
                "detected_type": "evtx",
                "parser": "evtx",
                "cores": 4,
                "parallel_mode": "multi",
                "file_count": 1,
                "completed": 1,
                "partial": 0,
                "failed": 0,
                "unsupported": 0,
                "throughput_mib_s": 1.0,
                "p50_wall_time_ms": 80.0,  # 60% slower at 4 cores
                "p95_wall_time_ms": 80.0,
                "peak_rss_bytes": 1000,
                "records_out": 1,
                "top_error_classes": [],
            },
        ]
        diff = build_diff(current, prev, threshold=SPEED_REGRESSION_THRESHOLD)
        by_cores = {row["cores"]: row for row in diff["parsers"]}
        self.assertFalse(by_cores[1]["speed_regression"])
        self.assertTrue(by_cores[4]["speed_regression"])
        self.assertEqual(by_cores[4]["verdict"], "worse")


class TestbedLeakCheckTests(SimpleTestCase):
    def setUp(self):
        load_schema.cache_clear()

    def test_valid_payload_passes(self):
        payload = _minimal_results()
        leak_check(payload)  # does not raise

    def test_path_in_notes_fails(self):
        files = [
            _minimal_file_row(
                structural_notes=["exception=ValueError"],
            )
        ]
        payload = _minimal_results(files=files)
        payload["files"][0]["structural_notes"] = ["read /Users/alice/secret.evtx"]
        with self.assertRaises(LeakCheckError):
            leak_check(payload)

    def test_forbidden_key_fails(self):
        payload = _minimal_results()
        payload["files"][0]["file_path"] = "x"  # type: ignore[index]
        with self.assertRaises(LeakCheckError):
            leak_check(payload)

    def test_cluster_description_with_exception_text_fails(self):
        payload = _minimal_results()
        payload["clusters"][0]["description"] = (
            "prefetch2es parse: failed reading /Users/alice/Evidence/host.evtx"
        )
        with self.assertRaises(LeakCheckError):
            leak_check(payload)

    def test_non_allowlisted_structural_note_fails(self):
        payload = _minimal_results()
        payload["files"][0]["structural_notes"] = ["SECRET_PAYLOAD_FROM_EVIDENCE"]
        with self.assertRaises(LeakCheckError):
            leak_check(payload)


class TestbedScorecardTests(SimpleTestCase):
    def test_scorecard_mentions_statuses_and_cores(self):
        files = [
            _minimal_file_row(
                file_id="1" * 64,
                parser="evtx",
                detected_type="evtx",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=1,
                parallel_mode="multi",
                wall_time_ms=100.0,
            ),
            _minimal_file_row(
                file_id="1" * 64,
                parser="evtx",
                detected_type="evtx",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=4,
                parallel_mode="multi",
                wall_time_ms=40.0,
            ),
            _minimal_file_row(
                file_id="2" * 64,
                status="FAILED",
                cores=1,
                parallel_mode="single_core_only",
            ),
        ]
        results = _minimal_results(files=files)
        results["core_counts"] = [1, 4]
        results["machine_cores"] = 8
        md = render_scorecard(results)
        self.assertIn("Completed", md)
        self.assertIn("Machine cores", md)
        self.assertIn("| Cores |", md)
        self.assertIn("single-core only", md)
        self.assertIn("Speedup vs 1 core", md)
        self.assertIn("at **4** cores", md)
        self.assertNotIn("/Users/", md)


class TestbedInventoryTests(SimpleTestCase):
    def test_inventory_routes_golden_headers(self):
        if not GOLDEN_DIR.is_dir():
            self.skipTest("routing golden samples missing")
        items = inventory_corpus(GOLDEN_DIR)
        self.assertGreater(len(items), 0)
        types = {i.decision.detected_type for i in items}
        self.assertIn("prefetch", types)


class TestbedImpliedTypeTests(SimpleTestCase):
    def test_extension_only_pf_reports_prefetch_type(self):
        """Regression: Type — with Parser prefetch2es must not appear.

        ``route_file`` leaves detected_type=None for extension-only matches
        (e.g. junk.pf without SCCA/MAM magic). The testbed must still report
        the implied artifact type so scorecards stay coherent.
        """
        self.assertEqual(implied_detected_type("prefetch2es"), "prefetch")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "NOTEPAD.EXE-ABCD1234.pf"
            path.write_bytes(b"not a real prefetch file")
            decision = route_file(str(path))
            self.assertEqual(decision.method, "extension")
            self.assertEqual(decision.chosen_parser, "prefetch2es")
            self.assertIsNone(decision.detected_type)

            salt = b"0123456789abcdef0123456789abcdef"
            item = CorpusItem(path=path, size_bytes=path.stat().st_size, decision=decision)
            work = Path(tmp) / "work"
            work.mkdir()
            with patch(
                "processor.testbed.runner._invoke_parse",
                side_effect=ValueError("invalid header at offset 0"),
            ):
                row = run_one(item, salt=salt, work_root=work, timing_repeats=1, warmup=False)

            self.assertEqual(row["parser"], "prefetch2es")
            self.assertEqual(row["detected_type"], "prefetch")
            self.assertEqual(row["routing_method"], "extension")
            self.assertEqual(row["parallel_mode"], "single_core_only")
            self.assertEqual(row["cores"], 1)
            self.assertIn("type inferred from extension", row["structural_notes"])


class TestbedPipelineSmokeTests(SimpleTestCase):
    def setUp(self):
        load_schema.cache_clear()

    def test_pipeline_on_synthetic_fixture(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            results = Path(tmp) / "results"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            # Office OLE stays unsupported; Jump List automatic destinations route
            # to jumplist2es and are no longer an UNSUPPORTED example.
            ole = corpus / "report.doc"
            ole.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 32)

            with (
                patch("processor.testbed.runner._invoke_parse") as mock_parse,
                patch.dict("os.environ", {"TESTBED_MACHINE_CORES": "8"}, clear=False),
            ):
                mock_parse.side_effect = ValueError(
                    "invalid header at offset 0 while reading /Users/alice/Evidence/secret.pf"
                )

                # Pin machine cores so --cores 1,4 is not capped on 2-CPU CI runners.
                payload = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    cores_spec="1,4",
                    timing_repeats=1,
                    warmup=False,
                )

            self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
            self.assertEqual(payload["sink"], "dry")
            self.assertEqual(payload["corpus_file_count"], 2)
            self.assertEqual(payload["core_counts"], [1, 4])
            self.assertEqual(payload["machine_cores"], 8)
            self.assertTrue(
                any(s.get("label") == "skipped (single-core only)" for s in payload["skipped"])
            )
            scorecard = (results / "testbed-scorecard.md").read_text(encoding="utf-8")
            self.assertIn("Sink:", scorecard)
            self.assertIn("skipped (single-core only)", scorecard)
            self.assertIn("## Stage split (dump / map / bulk)", scorecard)
            statuses = {f["status"] for f in payload["files"]}
            self.assertIn("FAILED", statuses)
            self.assertIn("UNSUPPORTED", statuses)
            for row in payload["files"]:
                self.assertRegex(row["file_id"], r"^[0-9a-f]{64}$")
                self.assertNotIn("path", row)
                self.assertIn(row["parallel_mode"], ("multi", "single_core_only"))
                if row.get("parser"):
                    self.assertIsNotNone(row.get("detected_type"))
                # Prefetch is single-core only → never measured at 4
                if row.get("parser") == "prefetch2es":
                    self.assertEqual(row["cores"], 1)
                    self.assertEqual(row["parallel_mode"], "single_core_only")
                    # FAILED rows that reached parse still carry stages under dry.
                    self.assertIsInstance(row.get("stages"), dict)
            for cluster in payload["clusters"]:
                self.assertTrue(is_allowed_cluster_description(cluster["description"]))
                self.assertNotIn("/Users/", cluster["description"])
                self.assertNotIn("Evidence", cluster["description"])
                self.assertNotIn("secret.pf", cluster["description"])
            self.assertTrue((results / "testbed-results.json").is_file())
            self.assertTrue((results / "testbed-scorecard.md").is_file())
            written = json.loads((results / "testbed-results.json").read_text(encoding="utf-8"))
            leak_check(written)
            scorecard = (results / "testbed-scorecard.md").read_text(encoding="utf-8")
            self.assertNotIn("| — | prefetch2es |", scorecard)
            self.assertIn("| prefetch | prefetch2es |", scorecard)
            self.assertIn("| Cores |", scorecard)
            self.assertIn("single-core only", scorecard)
            self.assertIn("Machine cores", scorecard)
            prefetch_rows = [f for f in payload["files"] if f.get("parser") == "prefetch2es"]
            self.assertTrue(prefetch_rows)
            for row in prefetch_rows:
                self.assertEqual(row["detected_type"], "prefetch")

    def test_empty_corpus_raises_zero_file_steps(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            results = Path(tmp) / "results"
            corpus.mkdir()
            with self.assertRaises(ValueError) as ctx:
                run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    core_counts=[1],
                    timing_repeats=1,
                    warmup=False,
                )
            self.assertIn("0 file-steps", str(ctx.exception))
            self.assertIn("0 readable files", str(ctx.exception))

    def test_single_core_only_multi_pass_is_zero_steps_not_error(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            results = Path(tmp) / "results"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "not_prefetch.pf")
            with (
                patch("processor.testbed.runner._invoke_parse") as mock_parse,
                patch.dict("os.environ", {"TESTBED_MACHINE_CORES": "2"}, clear=False),
            ):
                mock_parse.side_effect = ValueError("invalid header")
                # Cores=2 only: prefetch is single-core-only, so the pass is a
                # legitimate 0 file-steps skip, not an empty-mount error.
                payload = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    core_counts=[2],
                    timing_repeats=1,
                    warmup=False,
                    accumulate=True,
                )
            self.assertEqual(payload["corpus_file_count"], 1)
            self.assertEqual(payload["files"], [])
            self.assertTrue((results / "testbed-pass-2.json").is_file())


class TestbedMftAmplifierTests(SimpleTestCase):
    def test_amplify_deterministic_and_bounded(self):
        public_zip = (
            REPO_ROOT / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
        )
        if not public_zip.is_file():
            self.skipTest("public-evtx-mft.zip missing")
        source = load_public_e2e_mft(REPO_ROOT)
        stride = detect_stride(source)
        self.assertGreaterEqual(stride, 512)
        first = amplify_mft_bytes(source, TARGET_50_MIB)
        second = amplify_mft_bytes(source, TARGET_50_MIB)
        self.assertEqual(first, second)
        self.assertEqual(sha256_bytes(first), sha256_bytes(second))
        self.assertLessEqual(len(first), TARGET_50_MIB)
        self.assertEqual(len(first) % stride, 0)
        self.assertGreaterEqual(len(first), TARGET_50_MIB - stride)

    def test_ensure_amplified_writes_cache_only(self):
        source = b"FILE" + (b"\x00" * 28) + b"\x00\x04\x00\x00" + (b"\x00" * (1024 - 32))
        # Minimal fake: detect_stride falls back when next signature missing → 1024 default
        # Use two valid FILE records so stride detection succeeds.
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        # allocated size at offset 28
        rec[28:32] = (1024).to_bytes(4, "little")
        source = bytes(rec) + bytes(rec)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            path = ensure_amplified_mft(source=source, target_size=4096, cache_dir=cache)
            self.assertTrue(path.is_file())
            self.assertEqual(path.parent.resolve(), cache.resolve())
            good = path.read_bytes()
            again = ensure_amplified_mft(source=source, target_size=4096, cache_dir=cache)
            self.assertEqual(path, again)
            self.assertEqual(path.read_bytes(), good)
            # Corrupt cache must be rebuilt (sha check, not size alone).
            path.write_bytes(b"\x00" * len(good))
            rebuilt = ensure_amplified_mft(source=source, target_size=4096, cache_dir=cache)
            self.assertEqual(rebuilt.read_bytes(), good)


class TestbedDualMftTests(SimpleTestCase):
    def test_expand_mft_parsers(self):
        self.assertEqual(expand_testbed_parsers("mft2es"), ["mft", "mft-csv"])
        self.assertEqual(expand_testbed_parsers("mft"), ["mft", "mft-csv"])
        self.assertEqual(expand_testbed_parsers("mft-csv"), ["mft", "mft-csv"])
        self.assertEqual(expand_testbed_parsers("evtx"), ["evtx"])
        self.assertEqual(expand_testbed_parsers(None), [None])
        self.assertEqual(registry_parser_name(MFT_CSV_PARSER), "mft")
        self.assertEqual(_safe_token("mft-csv"), "mft-csv")

    def test_mft_csv_label_passes_leak_check(self):
        files = [
            _minimal_file_row(
                file_id="2" * 64,
                detected_type="mft",
                parser="mft-csv",
                status="FAILED",
                error_class="parse",
                structural_notes=["exception=ValueError"],
                cores=1,
                parallel_mode="multi",
                records_out=0,
            )
        ]
        payload = _minimal_results(files=files)
        self.assertEqual(payload["files"][0]["parser"], "mft-csv")
        self.assertTrue(payload["clusters"])
        self.assertEqual(payload["clusters"][0]["parser"], "mft-csv")
        self.assertTrue(is_allowed_cluster_description(payload["clusters"][0]["description"]))
        leak_check(payload)

    def test_sanitize_failure_strips_paths_and_basenames(self):
        raw = (
            "fe-mft failed exit_code=1: reading /Users/alice/Evidence/$MFT at /tmp/corpus/host.mft"
        )
        cleaned = sanitize_failure_text(raw)
        self.assertNotIn("/Users/", cleaned)
        self.assertNotIn("Evidence", cleaned)
        self.assertNotIn("$MFT", cleaned)
        self.assertNotIn("host.mft", cleaned)
        self.assertIn("exit_code=1", cleaned)

    def test_sanitize_failure_strips_traceback_markers(self):
        raw = (
            "Exception: Jump List parser failed: Traceback (most recent call last): "
            'File "/app/processor/parsers/shellitems/jump_lists/jumplist.py", line 23, '
            "in <module> from ..lnk_files.lnk import ( ImportError: attempted relative "
            "import with no known parent package"
        )
        cleaned = sanitize_failure_text(raw)
        self.assertNotIn("Traceback (most recent", cleaned)
        self.assertNotIn('File "', cleaned)
        self.assertNotIn("/app/", cleaned)
        payload = _minimal_results(
            files=[_minimal_file_row(status="FAILED", error_class="parse", failure_detail=cleaned)]
        )
        leak_check(payload)

    def test_scorecard_mft_head_to_head(self):
        files = [
            _minimal_file_row(
                file_id="1" * 64,
                detected_type="mft",
                parser="mft",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=1,
                parallel_mode="multi",
                records_out=100,
                fe_skipped_empty=3,
                fe_bad_signature=1,
                fe_fixup_mismatches=2,
            ),
            _minimal_file_row(
                file_id="1" * 64,
                detected_type="mft",
                parser="mft",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=4,
                parallel_mode="multi",
                records_out=100,
                wall_time_ms=5.0,
                fe_skipped_empty=3,
                fe_bad_signature=1,
                fe_fixup_mismatches=2,
            ),
            _minimal_file_row(
                file_id="1" * 64,
                detected_type="mft",
                parser="mft-csv",
                status="COMPLETED",
                error_class="",
                structural_notes=[],
                cores=1,
                parallel_mode="multi",
                records_out=100,
            ),
        ]
        results = _minimal_results(files=files)
        results["core_counts"] = [1, 4]
        md = render_scorecard(results)
        self.assertIn("MFT head-to-head", md)
        self.assertIn("Rust FE fe-mft", md)
        self.assertIn("Rust FE fe-mft (CSV)", md)
        self.assertIn("mft-csv", md)
        self.assertIn("MFT skip / stderr counters", md)
        self.assertIn("| mft | 1 | 3 | 1 | 2 | 0 |", md)

    def test_dry_es_public_mft_produces_records(self):
        """Harness must index >0 records on the public sample $MFT (fe-mft)."""
        public_zip = (
            REPO_ROOT / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
        )
        dump = REPO_ROOT / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft"
        if not public_zip.is_file():
            self.skipTest("public-evtx-mft.zip missing")
        if not dump.is_file():
            self.skipTest("fe-mft binary not built")

        import zipfile

        from processor.parsers.mft.mft2es import MFTParser
        from processor.testbed.dry_es import DryElasticsearch, dry_parse_environment

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with zipfile.ZipFile(public_zip) as zf:
                zf.extract("WS-PARSER/$MFT", path=tmp_path)
            mft_path = tmp_path / "WS-PARSER" / "$MFT"
            work = tmp_path / "media" / "contoso" / "WS-01"
            work.mkdir(parents=True)
            dest = work / "public.mft"
            dest.write_bytes(mft_path.read_bytes())

            with patch.dict(
                "os.environ",
                {
                    "FE_MFT_PATH": str(dump),
                    "FE_PARSER_THREADS": "1",
                },
                clear=False,
            ):
                with dry_parse_environment():
                    parser = MFTParser()
                    parser.es = DryElasticsearch()
                    result = parser.parse(dest, work, progress=None)

            self.assertTrue(
                result.success, msg=f"error={result.error!r} data={result.parsed_data!r}"
            )
            data = result.parsed_data or {}
            self.assertGreater(int(data.get("total_records") or 0), 0)

    def test_clusters_carry_failure_detail(self):
        files = [
            _minimal_file_row(
                file_id="1" * 64,
                failure_detail="AttributeError: put_mapping missing",
                process_exit_code=None,
                structural_notes=["exception=AttributeError", "index setup failed"],
            ),
            _minimal_file_row(
                file_id="2" * 64,
                failure_detail="AttributeError: put_mapping missing",
                structural_notes=["exception=AttributeError", "index setup failed"],
            ),
        ]
        clusters = build_clusters(files)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["failure_detail"], "AttributeError: put_mapping missing")
        self.assertIn("index setup failed", clusters[0]["description"])

    def test_dry_es_put_mapping_and_loud_unimplemented(self):
        es = DryElasticsearch()
        self.assertFalse(es.indices.exists(index="mft"))
        es.indices.create(index="mft", body={"mappings": {}})
        self.assertTrue(es.indices.exists(index="mft"))
        self.assertEqual(es.indices.put_mapping(index="mft", body={}), {"acknowledged": True})
        self.assertEqual(es.indices.put_settings(index="mft", body={}), {"acknowledged": True})
        self.assertIn("_shards", es.indices.refresh(index="mft"))
        with self.assertRaises(DryEsUnimplementedError) as ctx:
            es.indices.definitely_not_a_real_api()
        self.assertIn("unimplemented", str(ctx.exception))
        self.assertIn("harness bug", str(ctx.exception))

    def test_dry_es_string_source_bytes_indexed(self):
        """#433: ocsf-bulk string `_source` contributes its length to bytes_indexed."""
        source_json = '{"case_name":"contoso","system_name":"WS-01","path":"C:\\\\Users\\\\alice"}'
        action = {
            "_index": "mft",
            "_id": "contoso-ws01-1",
            "_source": source_json,
        }
        full_dumps = len(json.dumps(action, default=str).encode("utf-8"))
        sink = DryElasticsearch()
        self.assertTrue(sink.ingest_action(action))
        self.assertEqual(sink.records_indexed, 1)
        # String path counts the body length (plus metadata), not a re-dump of
        # the already-serialized `_source` inside a full-action dumps.
        self.assertGreaterEqual(sink.bytes_indexed, len(source_json.encode("utf-8")))
        self.assertLess(sink.bytes_indexed, full_dumps)

    def test_dry_es_dict_source_bytes_indexed(self):
        """#433: dict `_source` still falls back to full-action size via ingest."""
        action = {
            "_index": "mft",
            "_id": "contoso-ws01-2",
            "_source": {"case_name": "contoso", "system_name": "WS-01"},
        }
        expected = len(json.dumps(action, default=str).encode("utf-8"))
        sink = DryElasticsearch()
        self.assertTrue(sink.ingest_action(action))
        self.assertEqual(sink.records_indexed, 1)
        self.assertEqual(sink.bytes_indexed, expected)

    def test_dry_es_bulk_counts_ndjson_list_body(self):
        """#434: raw client.bulk list body increments records and bytes."""
        meta = '{"index":{"_id":"contoso|WS-01|1","_index":"mft"}}'
        source = '{"case_name":"contoso","system_name":"WS-01"}'
        sink = DryElasticsearch()
        resp = sink.bulk(body=[meta, source, meta, source])
        self.assertEqual(sink.records_indexed, 2)
        self.assertEqual(
            sink.bytes_indexed,
            2 * (len(meta.encode("utf-8")) + len(source.encode("utf-8"))),
        )
        self.assertFalse(resp["errors"])
        # Success-path dry responses omit synthetic items[] for speed; the MFT
        # raw consumer counts from the request chunk when errors is false.
        self.assertEqual(resp["items"], [])

    def test_dry_es_bulk_counts_ndjson_string_body(self):
        """#434: NDJSON string bodies must not report zero records (#338 trap)."""
        meta = '{"index":{"_id":"contoso|WS-01|2","_index":"mft"}}'
        source = '{"case_name":"contoso"}'
        body = f"{meta}\n{source}\n"
        sink = DryElasticsearch()
        resp = sink.bulk(body=body)
        self.assertEqual(sink.records_indexed, 1)
        self.assertEqual(
            sink.bytes_indexed,
            len(meta.encode("utf-8")) + len(source.encode("utf-8")),
        )
        self.assertFalse(resp["errors"])
        self.assertEqual(resp["items"], [])

    def test_scorecard_notes_dry_byte_counting_change(self):
        """#433: dry scorecards warn that bytes-indexed methodology changed."""
        dry_results = _minimal_results()
        dry_results["sink"] = "dry"
        md = render_scorecard(dry_results)
        self.assertIn("Dry byte counting (#433)", md)
        self.assertIn("len(_source)", md)
        es_results = _minimal_results()
        es_results["sink"] = "es-local"
        es_md = render_scorecard(es_results)
        self.assertNotIn("Dry byte counting (#433)", es_md)

    def test_peak_rss_sampler_sees_child_under_gil_load(self):
        """Out-of-process sampler must observe a child while the parent holds the GIL."""
        import subprocess
        import time

        from processor.testbed.memory import PeakRssSampler, current_rss_bytes

        baseline = current_rss_bytes()
        sampler = PeakRssSampler(interval_s=0.02)
        sampler.start()
        # Allocate a noticeable child RSS, then burn the GIL so an in-thread
        # sampler would miss samples. The external sampler should still see it.
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "blob = bytearray(8 * 1024 * 1024); import time; time.sleep(0.5)",
            ]
        )
        deadline = time.time() + 0.4
        while time.time() < deadline:
            sum(range(20_000))  # noqa: B018 — intentional GIL burn
        child.wait(timeout=2)
        peak = sampler.stop()
        # Child held ~8 MiB; require a clear lift over the pre-child baseline.
        self.assertGreaterEqual(peak, baseline + 4 * 1024 * 1024)

    def test_scorecard_shows_sink_and_skipped(self):
        results = _minimal_results(
            files=[
                _minimal_file_row(
                    file_id="1" * 64,
                    detected_type="mft",
                    parser="mft2es",
                    status="COMPLETED",
                    error_class="",
                    structural_notes=[],
                    records_out=10,
                )
            ]
        )
        results["core_counts"] = [1, 4]
        results["skipped"] = [
            {
                "detected_type": "mft",
                "parser": "mft2es",
                "cores": 4,
                "parallel_mode": "single_core_only",
                "reason": "single_core_only",
                "label": "skipped (single-core only)",
            }
        ]
        md = render_scorecard(results)
        self.assertIn("Sink:", md)
        self.assertIn("**dry**", md)
        self.assertIn("Skipped core counts", md)
        self.assertIn("skipped (single-core only)", md)


class TestbedProgressTests(SimpleTestCase):
    def test_parser_display_and_step_format(self):
        from io import StringIO

        from processor.testbed.progress import (
            ProgressReporter,
            parser_display_name,
            short_file_id,
        )

        self.assertEqual(parser_display_name("mft"), "FE")
        self.assertEqual(parser_display_name("mft-csv"), "FE-csv")
        self.assertEqual(parser_display_name("mft2es"), "FE")
        self.assertEqual(short_file_id("abcdef0123456789" + "0" * 48), "abcdef012345")

        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp)
            buf = StringIO()
            with ProgressReporter(
                results_dir=results,
                total_steps=2,
                quiet=False,
                stream=buf,
                log_path=results / "testbed-run-test.log",
            ) as reporter:
                reporter.step_line(
                    cores=1,
                    parser="mft",
                    file_index=1,
                    file_total=2,
                    file_id="a" * 64,
                    kind="warmup",
                    attempt=0,
                    attempts=1,
                    seconds=0.42,
                    records=12,
                    status="COMPLETED",
                )
                reporter.step_line(
                    cores=1,
                    parser="mft-csv",
                    file_index=2,
                    file_total=2,
                    file_id="b" * 64,
                    kind="repeat",
                    attempt=1,
                    attempts=1,
                    seconds=0.5,
                    records=0,
                    status="FAILED",
                )
                reporter.after_file(
                    {
                        "status": "FAILED",
                        "records_out": 0,
                        "failure_detail": "AttributeError: put_mapping missing",
                    }
                )
            text = buf.getvalue()
            log_text = (results / "testbed-run-test.log").read_text(encoding="utf-8")
            self.assertIn("[1c] FE file 1/2 id=aaaaaaaaaaaa warm-up 0.42s records=12", text)
            self.assertIn("[1c] FE-csv file 2/2", text)
            self.assertIn("fail: AttributeError: put_mapping missing", text)
            self.assertIn("summary:", text)
            self.assertIn("remaining~", text)
            self.assertEqual(text, log_text)
            self.assertNotIn("/", text.split("id=")[1].split()[0])  # id token has no slash
            self.assertNotIn(".mft", text.lower())
            self.assertNotIn("Users", text)

    def test_quiet_suppresses_step_but_not_summary(self):
        from io import StringIO

        from processor.testbed.progress import ProgressReporter

        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp)
            buf = StringIO()
            with ProgressReporter(
                results_dir=results,
                total_steps=1,
                quiet=True,
                stream=buf,
                log_path=results / "testbed-run-quiet.log",
            ) as reporter:
                reporter.step_line(
                    cores=1,
                    parser="mft",
                    file_index=1,
                    file_total=1,
                    file_id="c" * 64,
                    kind="repeat",
                    attempt=1,
                    attempts=1,
                    seconds=0.1,
                    records=3,
                )
                reporter.after_file({"status": "COMPLETED", "records_out": 3})
            console = buf.getvalue()
            log_text = (results / "testbed-run-quiet.log").read_text(encoding="utf-8")
            self.assertNotIn("warm-up", console)
            self.assertNotIn("[1c]", console)
            self.assertIn("summary:", console)
            self.assertIn("[1c] FE", log_text)

    def test_public_mft_progress_lines(self):
        """Sample progress on the public e2e $MFT — no client content."""
        from io import StringIO

        zip_path = (
            REPO_ROOT / "frontend" / "findevilanalyzer" / "e2e" / "fixtures" / "public-evtx-mft.zip"
        )
        if not zip_path.is_file():
            self.skipTest("public e2e fixture zip missing")

        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "corpus"
            results = root / "results"
            corpus.mkdir()
            results.mkdir()
            with zipfile.ZipFile(zip_path) as zf:
                for name in zf.namelist():
                    if name.rstrip("/").endswith("$MFT") or name.endswith("MFT"):
                        target = corpus / "SAMPLE_MFT"
                        target.write_bytes(zf.read(name))
                        break
                else:
                    self.skipTest("no $MFT member in public zip")

            buf = StringIO()

            def capture(msg: str) -> None:
                buf.write(msg + "\n")

            # Patch ProgressReporter stream via env log + capturing print is hard;
            # run with a patched ProgressReporter stream by monkeypatching class.
            from processor.testbed import progress as progress_mod

            real_init = progress_mod.ProgressReporter.__init__

            def patched_init(self, *args, **kwargs):
                kwargs.setdefault("stream", buf)
                real_init(self, *args, **kwargs)

            with (
                patch.object(progress_mod.ProgressReporter, "__init__", patched_init),
                patch("processor.testbed.pipeline.machine_core_count", return_value=2),
            ):
                payload = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    cores_spec="1",
                    timing_repeats=1,
                    warmup=True,
                    quiet=False,
                )

            text = buf.getvalue()
            logs = list(results.glob("testbed-run-*.log"))
            self.assertTrue(logs)
            log_text = logs[0].read_text(encoding="utf-8")
            self.assertIn("[1c] FE", text)
            self.assertIn("[1c] FE-csv", text)
            self.assertIn("warm-up", text)
            self.assertIn("repeat 1/1", text)
            self.assertIn("summary:", text)
            self.assertIn("id=", text)
            self.assertNotIn("SAMPLE_MFT", text)
            self.assertNotIn("SAMPLE_MFT", log_text)
            self.assertNotIn(str(corpus), text)
            self.assertEqual(len(payload.get("files") or []), 2)
            for row in payload["files"]:
                self.assertRegex(row["file_id"], r"^[0-9a-f]{64}$")
                self.assertIn(row.get("parser"), ("mft", "mft-csv"))


def _successful_summary(**overrides):
    row = {
        "detected_type": "prefetch",
        "parser": "prefetch2es",
        "cores": 1,
        "parallel_mode": "single_core_only",
        "file_count": 1,
        "completed": 1,
        "partial": 0,
        "failed": 0,
        "unsupported": 0,
        "throughput_mib_s": 1.0,
        "p50_wall_time_ms": 100.0,
        "p95_wall_time_ms": 110.0,
        "peak_rss_bytes": 1000,
        "records_out": 5,
        "top_error_classes": [],
    }
    row.update(overrides)
    return row


class TestbedBaselineTests(SimpleTestCase):
    def test_corpus_fingerprint_is_stable_and_path_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            corpus.mkdir()
            fp = corpus_fingerprint(corpus)
            self.assertRegex(fp, r"^[0-9a-f]{16}$")
            self.assertEqual(fp, corpus_fingerprint(corpus))
            self.assertNotIn("corpus", fp)

    def test_is_successful_run_rejects_failures_partial_and_zero_records(self):
        ok = _minimal_results(
            files=[
                _minimal_file_row(
                    status="COMPLETED",
                    error_class="",
                    structural_notes=[],
                    records_out=3,
                )
            ]
        )
        self.assertTrue(is_successful_run(ok))

        failed = _minimal_results(files=[_minimal_file_row(status="FAILED", records_out=0)])
        self.assertFalse(is_successful_run(failed))

        zero = _minimal_results(
            files=[
                _minimal_file_row(
                    status="COMPLETED",
                    error_class="",
                    structural_notes=[],
                    records_out=0,
                )
            ]
        )
        self.assertFalse(is_successful_run(zero))

        partial = {
            "summaries": [
                _successful_summary(partial=1, completed=0, records_out=2),
            ]
        }
        self.assertFalse(is_successful_run(partial))

    def test_save_clear_and_select_pinned_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            corpus_fp = "a" * 16
            sink = "dry"
            good = _minimal_results(
                files=[
                    _minimal_file_row(
                        status="COMPLETED",
                        error_class="",
                        structural_notes=[],
                        records_out=4,
                    )
                ]
            )
            good["generated_at"] = "2026-12-01T00:00:00Z"
            good["git_sha"] = "abcd1234ef00"
            path = save_baseline(results_dir, good, sink=sink, corpus_fp=corpus_fp)
            self.assertTrue(path.is_file())
            self.assertEqual(
                path.name, baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp).name
            )

            ref, skipped, ignored = select_comparison_ref(
                results_dir, sink=sink, corpus_fp=corpus_fp
            )
            self.assertIsNotNone(ref)
            self.assertEqual(ref.kind, "pinned_baseline")
            self.assertEqual(ref.generated_at, "2026-12-01T00:00:00Z")
            self.assertEqual(ref.git_sha, "abcd1234ef00")
            self.assertEqual(skipped, 0)
            self.assertFalse(ignored)

            self.assertTrue(clear_baseline(results_dir, sink=sink, corpus_fp=corpus_fp))
            self.assertFalse(baseline_path(results_dir, sink=sink, corpus_fp=corpus_fp).is_file())

    def test_clear_baseline_when_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            self.assertFalse(clear_baseline(results_dir, sink="dry", corpus_fp="d" * 16))

    def test_corrupt_pin_is_ignored_with_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            corpus_fp = "e" * 16
            pin = baseline_path(results_dir, sink="dry", corpus_fp=corpus_fp)
            pin.write_text("{not-json", encoding="utf-8")

            good = _minimal_results(
                files=[
                    _minimal_file_row(
                        status="COMPLETED",
                        error_class="",
                        structural_notes=[],
                        records_out=2,
                    )
                ]
            )
            good["generated_at"] = "2026-12-09T00:00:00Z"
            good["git_sha"] = "cafebabe0003"
            (results_dir / "testbed-results.json").write_text(json.dumps(good), encoding="utf-8")

            ref, skipped, ignored = select_comparison_ref(
                results_dir, sink="dry", corpus_fp=corpus_fp
            )
            self.assertTrue(ignored)
            self.assertIsNotNone(ref)
            self.assertEqual(ref.kind, "last_successful")
            self.assertEqual(ref.git_sha, "cafebabe0003")
            self.assertEqual(skipped, 0)

            good["diff"] = {
                "previous_generated_at": good["generated_at"],
                "parsers": [],
            }
            md = render_scorecard(
                good,
                comparison={
                    "kind": "last_successful",
                    "generated_at": good["generated_at"],
                    "git_sha": good["git_sha"],
                    "skipped_unsuccessful": 0,
                    "ignored_unreadable_pin": True,
                },
            )
            self.assertIn("Ignored unreadable pinned baseline file.", md)

    def test_sink_mismatch_is_not_counted_as_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            corpus_fp = "f" * 16
            other_sink = _minimal_results(
                files=[
                    _minimal_file_row(
                        status="COMPLETED",
                        error_class="",
                        structural_notes=[],
                        records_out=2,
                    )
                ]
            )
            other_sink["sink"] = "es-local"
            other_sink["generated_at"] = "2026-12-08T00:00:00Z"
            (results_dir / "testbed-results.json").write_text(
                json.dumps(other_sink), encoding="utf-8"
            )
            ref, skipped, ignored = select_comparison_ref(
                results_dir, sink="dry", corpus_fp=corpus_fp
            )
            self.assertIsNone(ref)
            self.assertEqual(skipped, 0)
            self.assertFalse(ignored)

    def test_select_skips_unsuccessful_and_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            corpus_fp = "b" * 16
            failed = _minimal_results(files=[_minimal_file_row(status="FAILED")])
            failed["generated_at"] = "2026-12-10T00:00:00Z"
            failed["git_sha"] = "deadbeef0001"
            (results_dir / "testbed-results.json").write_text(json.dumps(failed), encoding="utf-8")

            good = _minimal_results(
                files=[
                    _minimal_file_row(
                        status="COMPLETED",
                        error_class="",
                        structural_notes=[],
                        records_out=2,
                    )
                ]
            )
            good["generated_at"] = "2026-12-09T00:00:00Z"
            good["git_sha"] = "cafebabe0002"
            (results_dir / "testbed-results.previous.json").write_text(
                json.dumps(good), encoding="utf-8"
            )

            ref, skipped, ignored = select_comparison_ref(
                results_dir, sink="dry", corpus_fp=corpus_fp
            )
            self.assertIsNotNone(ref)
            self.assertEqual(ref.kind, "last_successful")
            self.assertEqual(ref.generated_at, "2026-12-09T00:00:00Z")
            self.assertEqual(ref.git_sha, "cafebabe0002")
            self.assertGreaterEqual(skipped, 1)
            self.assertFalse(ignored)

            prev_ref, prev_skipped = select_previous_run_ref(results_dir, sink="dry")
            self.assertIsNotNone(prev_ref)
            self.assertEqual(prev_ref.kind, "previous_run")
            self.assertGreaterEqual(prev_skipped, 1)

    def test_refuse_to_save_unsuccessful_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            results_dir = Path(tmp)
            bad = _minimal_results(files=[_minimal_file_row(status="FAILED")])
            with self.assertRaises(ValueError):
                save_baseline(results_dir, bad, sink="dry", corpus_fp="c" * 16)

    def test_scorecard_names_baseline_date_and_git_sha(self):
        results = _minimal_results(
            files=[
                _minimal_file_row(
                    status="COMPLETED",
                    error_class="",
                    structural_notes=[],
                    records_out=2,
                )
            ],
            diff={
                "previous_generated_at": "2026-12-01T12:00:00Z",
                "parsers": [
                    {
                        "parser": "prefetch2es",
                        "detected_type": "prefetch",
                        "cores": 1,
                        "status_delta": {
                            "completed": 0,
                            "partial": 0,
                            "failed": 0,
                            "unsupported": 0,
                        },
                        "p50_ratio": 1.0,
                        "speed_regression": False,
                        "verdict": "same",
                    }
                ],
            },
        )
        md = render_scorecard(
            results,
            comparison={
                "kind": "pinned_baseline",
                "generated_at": "2026-12-01T12:00:00Z",
                "git_sha": "abc1234def56",
                "skipped_unsuccessful": 1,
                "skip_reason": "failures or 0 records",
            },
        )
        self.assertIn("## Diff vs pinned baseline", md)
        self.assertIn("Pinned baseline: `2026-12-01T12:00:00Z` (git `abc1234def56`)", md)
        self.assertIn("Skipped **1** unsuccessful prior run(s)", md)
        self.assertIn("failures or 0 records", md)

    def test_pipeline_save_baseline_and_compare(self):
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")

        class _OkResult:
            success = True
            error = None
            parsed_data = {"total_records": 3, "failed_records": 0}

        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            results = Path(tmp) / "results"
            corpus.mkdir()
            shutil.copy(SYNTH_PREFETCH, corpus / "sample.pf")

            with (
                patch(
                    "processor.testbed.runner._invoke_parse",
                    return_value=_OkResult(),
                ),
                patch.dict("os.environ", {"TESTBED_MACHINE_CORES": "2"}, clear=False),
            ):
                first = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    cores_spec="1",
                    timing_repeats=1,
                    warmup=False,
                    save_baseline_flag=True,
                )
            self.assertTrue(is_successful_run(first))
            fp = corpus_fingerprint(corpus)
            pin = baseline_path(results, sink="dry", corpus_fp=fp)
            self.assertTrue(pin.is_file())

            with (
                patch(
                    "processor.testbed.runner._invoke_parse",
                    return_value=_OkResult(),
                ),
                patch.dict("os.environ", {"TESTBED_MACHINE_CORES": "2"}, clear=False),
            ):
                second = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    cores_spec="1",
                    timing_repeats=1,
                    warmup=False,
                    compare_previous=True,
                )
            scorecard = (results / "testbed-scorecard.md").read_text(encoding="utf-8")
            self.assertIn("Diff vs pinned baseline", scorecard)
            self.assertIn("Pinned baseline:", scorecard)
            # Second section may appear when previous differs from the pin.
            self.assertIsNotNone(second.get("diff"))


class TestbedStageSplitTests(SimpleTestCase):
    """Ticket 2/3 acceptance: models, stats, schema, scorecard, console (#386)."""

    def setUp(self):
        load_schema.cache_clear()

    def test_stage_models_cover_every_registry_key(self):
        from processor.parser_registry import PARSER_MODULE_PATHS
        from processor.testbed.stages import STAGE_MODEL_VALUES, STAGE_MODELS

        missing = sorted(set(PARSER_MODULE_PATHS) - set(STAGE_MODELS))
        self.assertEqual(missing, [], f"STAGE_MODELS missing keys: {missing}")
        for key, model in STAGE_MODELS.items():
            self.assertIn(model, STAGE_MODEL_VALUES, f"{key} -> {model}")

    def test_file_stages_arithmetic(self):
        from processor.testbed.stages import build_file_stages

        stages = build_file_stages(
            model="stream_child",
            wall_ms=100.0,
            dump_ms=10.0,
            map_ms=70.0,
            bulk_ms=15.0,
            child_cpu_ms=12.0,
        )
        total = stages["dump_ms"] + stages["map_ms"] + stages["bulk_ms"] + stages["other_ms"]
        self.assertAlmostEqual(total, stages["wall_ms"], delta=0.01)
        for key in ("dump_ms", "map_ms", "bulk_ms", "other_ms", "child_cpu_ms"):
            self.assertGreaterEqual(stages[key], 0.0)
        in_proc = build_file_stages(
            model="in_process",
            wall_ms=50.0,
            dump_ms=999.0,
            map_ms=40.0,
            bulk_ms=5.0,
            child_cpu_ms=0.0,
        )
        self.assertIsNone(in_proc["dump_ms"])
        self.assertAlmostEqual(
            in_proc["map_ms"] + in_proc["bulk_ms"] + in_proc["other_ms"],
            in_proc["wall_ms"],
            delta=0.01,
        )

    def test_file_stages_over_attribution_clamped(self):
        from processor.testbed.stages import build_file_stages

        stages = build_file_stages(
            model="stream_child",
            wall_ms=100.0,
            dump_ms=80.0,
            map_ms=80.0,
            bulk_ms=80.0,
            child_cpu_ms=1.0,
        )
        total = stages["dump_ms"] + stages["map_ms"] + stages["bulk_ms"] + stages["other_ms"]
        self.assertAlmostEqual(total, stages["wall_ms"], delta=0.01)
        self.assertEqual(stages["other_ms"], 0.0)
        self.assertLess(stages["dump_ms"], 80.0)
        self.assertGreaterEqual(stages["dump_ms"], 0.0)

    def test_summary_stages_skips_failed_rows_a3(self):
        completed = _minimal_file_row(
            status="COMPLETED",
            error_class="",
            wall_time_ms=100.0,
            records_out=10,
            stages={
                "model": "stream_child",
                "wall_ms": 100.0,
                "dump_ms": 10.0,
                "map_ms": 70.0,
                "bulk_ms": 15.0,
                "other_ms": 5.0,
                "child_cpu_ms": 8.0,
            },
        )
        failed = _minimal_file_row(
            file_id="b" * 64,
            status="FAILED",
            wall_time_ms=50.0,
            stages={
                "model": "stream_child",
                "wall_ms": 50.0,
                "dump_ms": 40.0,
                "map_ms": 5.0,
                "bulk_ms": 1.0,
                "other_ms": 4.0,
                "child_cpu_ms": 1.0,
            },
        )
        summaries = build_summaries([completed, failed])
        self.assertEqual(len(summaries), 1)
        stages = summaries[0]["stages"]
        self.assertIsNotNone(stages)
        self.assertEqual(stages["files"], 1)
        self.assertEqual(stages["wall_ms"], 100.0)
        self.assertEqual(stages["dump_ms"], 10.0)
        pct_sum = stages["dump_pct"] + stages["map_pct"] + stages["bulk_pct"] + stages["other_pct"]
        self.assertAlmostEqual(pct_sum, 100.0, delta=0.3)
        self.assertTrue(stages["small_sample"])

    def test_finalize_mixed_pass_files_a4(self):
        from processor.testbed.pipeline import finalize_passes

        with tempfile.TemporaryDirectory() as tmp:
            results = Path(tmp)
            with_stages = _minimal_file_row(
                status="COMPLETED",
                error_class="",
                wall_time_ms=250.0,
                records_out=5,
                stages={
                    "model": "child_file",
                    "wall_ms": 250.0,
                    "dump_ms": 100.0,
                    "map_ms": 100.0,
                    "bulk_ms": 40.0,
                    "other_ms": 10.0,
                    "child_cpu_ms": 90.0,
                },
            )
            without = _minimal_file_row(
                file_id="c" * 64,
                status="COMPLETED",
                error_class="",
                wall_time_ms=250.0,
                records_out=5,
                cores=2,
            )
            # Older pass: no stages key at all.
            without.pop("stages", None)

            def _pass(cores: int, files: list) -> None:
                payload = {
                    "schema_version": SCHEMA_VERSION,
                    "generated_at": "2026-12-11T00:00:00Z",
                    "git_sha": "abc1234",
                    "machine_cores": 4,
                    "core_counts": [cores],
                    "timing_repeats": 1,
                    "warmup": False,
                    "sink": "dry",
                    "corpus_file_count": len(files),
                    "pass_cores": cores,
                    "files": files,
                    "skipped": [],
                }
                (results / f"testbed-pass-{cores}.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )

            _pass(1, [with_stages])
            _pass(2, [without])
            lines: list[str] = []
            with patch(
                "processor.testbed.pipeline.corpus_fingerprint",
                return_value="a" * 16,
            ):
                payload = finalize_passes(results_dir=results, progress=lines.append)
            leak_check(payload)
            by_cores = {int(s["cores"]): s for s in payload["summaries"]}
            self.assertEqual(by_cores[1]["stages"]["files"], 1)
            self.assertIsNone(by_cores[2]["stages"])
            stage_lines = [line for line in lines if line.startswith("stages [")]
            self.assertEqual(len(stage_lines), len(payload["summaries"]))
            self.assertTrue(any("stages [2c]" in line and "—" in line for line in stage_lines))
            self.assertTrue(any("stages [1c]" in line and "ms" in line for line in stage_lines))
            # #476: pass JSON kept after finalize (no automatic deletion).
            self.assertTrue((results / "testbed-pass-1.json").is_file())
            self.assertTrue((results / "testbed-pass-2.json").is_file())

    def test_median_low_selects_lower_middle_repeat(self):
        from processor.testbed.inventory import CorpusItem
        from processor.testbed.runner import _median_low_index, run_one

        # Odd: middle value; even: lower of the two middle values.
        self.assertEqual(_median_low_index([10.0, 30.0, 20.0]), 2)
        self.assertEqual(_median_low_index([40.0, 10.0, 30.0, 20.0]), 3)

        walls = [400.0, 100.0, 300.0, 200.0]
        # Sorted: 100, 200, 300, 400 → median = 250; median-low = 200 (index 3).

        def fake_parse_once(**kwargs):
            i = fake_parse_once.n
            fake_parse_once.n += 1
            wall = walls[i]
            return {
                "status": "COMPLETED",
                "wall_time_ms": wall,
                "peak_rss_bytes": 1024,
                "records_out": 1,
                "failed_records": 0,
                "error_class": "",
                "failure_byte_offset": None,
                "structural_notes": [],
                "process_exit_code": None,
                "failure_detail": "",
                "sanitized_stderr_tail": "",
                "fe_skipped_empty": 0,
                "fe_bad_signature": 0,
                "fe_fixup_mismatches": 0,
                "legacy_stderr_error_count": 0,
                "stages": {
                    "model": "in_process",
                    "wall_ms": wall,
                    "dump_ms": None,
                    "map_ms": wall * 0.8,
                    "bulk_ms": wall * 0.1,
                    "other_ms": wall * 0.1,
                    "child_cpu_ms": 0.0,
                },
            }

        fake_parse_once.n = 0

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sample.bin"
            path.write_bytes(b"FE_SYNTHETIC_MEDIAN_LOW")
            work = root / "work"
            work.mkdir()
            item = CorpusItem(
                path=path,
                size_bytes=path.stat().st_size,
                decision=route_file(path),
            )
            with patch("processor.testbed.runner._parse_once", side_effect=fake_parse_once):
                row = run_one(
                    item,
                    salt=b"contoso-salt",
                    work_root=work,
                    cores=1,
                    timing_repeats=4,
                    warmup=False,
                    parser_name="registry",
                )
            self.assertEqual(row["wall_time_ms"], 250.0)
            self.assertIsInstance(row["stages"], dict)
            self.assertEqual(row["stages"]["wall_ms"], 200.0)
            self.assertNotEqual(row["stages"]["wall_ms"], row["wall_time_ms"])

    def test_warmup_does_not_install_stage_recorder(self):
        from processor.parsers.stage_timing import get_recorder
        from processor.testbed.inventory import CorpusItem
        from processor.testbed.runner import run_one

        seen: list[bool] = []

        def fake_invoke(parser, parser_name, input_file, system_folder):
            from processor.parsers.base_parser import ParserResult

            seen.append(get_recorder() is not None)
            return ParserResult(
                success=True,
                parsed_data={"total_records": 1, "failed_records": 0},
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sample.bin"
            path.write_bytes(b"FE_SYNTHETIC_WARMUP")
            work = root / "work"
            work.mkdir()
            item = CorpusItem(
                path=path,
                size_bytes=path.stat().st_size,
                decision=route_file(path),
            )
            with (
                patch("processor.testbed.runner._invoke_parse", side_effect=fake_invoke),
                patch.dict("os.environ", {"TESTBED_STAGE_TIMING": "1"}, clear=False),
            ):
                row = run_one(
                    item,
                    salt=b"contoso-salt",
                    work_root=work,
                    cores=1,
                    timing_repeats=1,
                    warmup=True,
                    parser_name="registry",
                )
            # warm-up then one timed repeat
            self.assertEqual(seen, [False, True])
            self.assertIsInstance(row.get("stages"), dict)

    def test_core_counts_carry_stages_per_parser(self):
        files = [
            _minimal_file_row(
                parser="mft",
                detected_type="mft",
                status="COMPLETED",
                error_class="",
                cores=1,
                parallel_mode="multi",
                wall_time_ms=300.0,
                records_out=10,
                stages={
                    "model": "stream_child",
                    "wall_ms": 300.0,
                    "dump_ms": 20.0,
                    "map_ms": 250.0,
                    "bulk_ms": 20.0,
                    "other_ms": 10.0,
                    "child_cpu_ms": 30.0,
                },
            ),
            _minimal_file_row(
                file_id="d" * 64,
                parser="mft",
                detected_type="mft",
                status="COMPLETED",
                error_class="",
                cores=4,
                parallel_mode="multi",
                wall_time_ms=200.0,
                records_out=10,
                stages={
                    "model": "stream_child",
                    "wall_ms": 200.0,
                    "dump_ms": 40.0,
                    "map_ms": 140.0,
                    "bulk_ms": 15.0,
                    "other_ms": 5.0,
                    "child_cpu_ms": 180.0,
                },
            ),
            _minimal_file_row(
                file_id="e" * 64,
                parser="prefetch2es",
                detected_type="prefetch",
                status="COMPLETED",
                error_class="",
                cores=1,
                parallel_mode="single_core_only",
                wall_time_ms=300.0,
                records_out=2,
                stages={
                    "model": "child_file",
                    "wall_ms": 300.0,
                    "dump_ms": 200.0,
                    "map_ms": 80.0,
                    "bulk_ms": 10.0,
                    "other_ms": 10.0,
                    "child_cpu_ms": 190.0,
                },
            ),
        ]
        summaries = build_summaries(files)
        keyed = {(s["parser"], int(s["cores"])): s for s in summaries}
        self.assertIsInstance(keyed[("mft", 1)]["stages"], dict)
        self.assertIsInstance(keyed[("mft", 4)]["stages"], dict)
        self.assertIsInstance(keyed[("prefetch2es", 1)]["stages"], dict)
        md = render_scorecard(_minimal_results(files=files, summaries=summaries))
        self.assertIn("## Stage split (dump / map / bulk)", md)
        self.assertIn("stream_child", md)
        stage_section = md.split("## Stage split (dump / map / bulk)", 1)[1].split("## ", 1)[0]
        data_rows = [
            line
            for line in stage_section.splitlines()
            if line.startswith("|") and "Type" not in line and "---" not in line
        ]
        self.assertEqual(len(data_rows), len(summaries))

    def test_console_lines_a2_in_process_and_stream_child(self):
        from processor.testbed.stages import format_stages_console_line

        stream = {
            "parser": "mft",
            "cores": 4,
            "stages": {
                "model": "stream_child",
                "files": 2,
                "wall_ms": 2900.0,
                "dump_ms": 120.5,
                "map_ms": 2740.0,
                "bulk_ms": 18.1,
                "other_ms": 21.4,
                "child_cpu_ms": 400.0,
                "dump_pct": 4.2,
                "map_pct": 94.5,
                "bulk_pct": 0.6,
                "other_pct": 0.7,
                "small_sample": False,
            },
        }
        in_proc = {
            "parser": "registry",
            "cores": 1,
            "stages": {
                "model": "in_process",
                "files": 1,
                "wall_ms": 500.0,
                "dump_ms": None,
                "map_ms": 450.0,
                "bulk_ms": 40.0,
                "other_ms": 10.0,
                "child_cpu_ms": 0.0,
                "dump_pct": None,
                "map_pct": 90.0,
                "bulk_pct": 8.0,
                "other_pct": 2.0,
                "small_sample": False,
            },
        }
        line_s = format_stages_console_line(stream)
        line_i = format_stages_console_line(in_proc)
        self.assertIn("stages [4c]", line_s)
        self.assertIn("dump", line_s)
        self.assertIn("ms", line_s)
        self.assertIn("%", line_s)
        self.assertLessEqual(len(line_s), 160)
        self.assertIn("stages [1c]", line_i)
        self.assertIn("dump —", line_i)
        self.assertIn("map ", line_i)
        self.assertIn("ms", line_i)
        self.assertIn("%", line_i)
        self.assertLessEqual(len(line_i), 160)
        null_line = format_stages_console_line({"parser": "registry", "cores": 2, "stages": None})
        self.assertEqual(null_line, "stages [2c] registry: —")

    def test_progress_worst_case_step_line_length(self):
        from io import StringIO

        from processor.testbed.progress import ProgressReporter

        with tempfile.TemporaryDirectory() as tmp:
            buf = StringIO()
            with ProgressReporter(
                results_dir=Path(tmp),
                total_steps=99999,
                quiet=False,
                stream=buf,
                log_path=Path(tmp) / "run.log",
            ) as reporter:
                reporter.step_line(
                    cores=99999,
                    parser="prefetch2es",
                    file_index=99999,
                    file_total=99999,
                    file_id="f" * 64,
                    kind="repeat",
                    attempt=9,
                    attempts=9,
                    seconds=999999.99,
                    records=999999999,
                    status="FAILED",
                    stages={
                        "model": "child_file",
                        "wall_ms": 1000.0,
                        "dump_ms": 1000.0,
                        "map_ms": 1000.0,
                        "bulk_ms": 1000.0,
                        "other_ms": 0.0,
                        "child_cpu_ms": 0.0,
                    },
                )
                # Force truncation with an oversized parser label.
                reporter.step_line(
                    cores=99999,
                    parser="x" * 80,
                    file_index=99999,
                    file_total=99999,
                    file_id="f" * 64,
                    kind="repeat",
                    attempt=9,
                    attempts=9,
                    seconds=999999.99,
                    records=999999999,
                    status="FAILED",
                    stages={
                        "model": "child_file",
                        "wall_ms": 1000.0,
                        "dump_ms": 1000.0,
                        "map_ms": 1000.0,
                        "bulk_ms": 1000.0,
                        "other_ms": 0.0,
                        "child_cpu_ms": 0.0,
                    },
                )
            lines = buf.getvalue().strip().splitlines()
            self.assertLessEqual(len(lines[0]), 120)
            self.assertIn("d/m/b", lines[0])
            self.assertEqual(len(lines[1]), 120)
            self.assertTrue(lines[1].endswith("…"))
            # summary/fail formats unchanged elsewhere
            reporter2_buf = StringIO()
            with ProgressReporter(
                results_dir=Path(tmp),
                total_steps=1,
                quiet=False,
                stream=reporter2_buf,
                log_path=Path(tmp) / "run2.log",
            ) as reporter2:
                reporter2.after_file(
                    {
                        "status": "FAILED",
                        "records_out": 0,
                        "failure_detail": "parse failed",
                    }
                )
            text = reporter2_buf.getvalue()
            self.assertIn("fail: parse failed", text)
            self.assertIn("summary: done=", text)

    def test_schema_rejects_unknown_model_and_extra_keys(self):
        from processor.testbed.schema_validate import validate_results

        good = _minimal_results(
            files=[
                _minimal_file_row(
                    status="COMPLETED",
                    error_class="",
                    stages={
                        "model": "stream_child",
                        "wall_ms": 10.0,
                        "dump_ms": 1.0,
                        "map_ms": 7.0,
                        "bulk_ms": 1.0,
                        "other_ms": 1.0,
                        "child_cpu_ms": 0.0,
                    },
                )
            ]
        )
        self.assertEqual(validate_results(good), [])
        leak_check(good)

        bad_model = json.loads(json.dumps(good))
        bad_model["files"][0]["stages"]["model"] = "not_a_model"
        self.assertTrue(validate_results(bad_model))

        bad_extra = json.loads(json.dumps(good))
        bad_extra["files"][0]["stages"]["secret_path"] = "/tmp/x"
        self.assertTrue(validate_results(bad_extra))

        bundled = (
            Path(__file__).resolve().parent / "testbed" / "schemas" / "testbed_results.schema.json"
        )
        spec_copy = (
            Path(__file__).resolve().parents[2] / "spec" / "spec-schema-testbed-results.schema.json"
        )
        self.assertEqual(bundled.read_text(encoding="utf-8"), spec_copy.read_text(encoding="utf-8"))

    def test_es_local_stub_bulk_ms_a8(self):
        import json as json_mod

        from processor.parsers.base_parser import ParserResult
        from processor.testbed.inventory import CorpusItem
        from processor.testbed.runner import run_one

        class BulkStub:
            """Satisfies elasticsearch.helpers.streaming_bulk via client.bulk()."""

            def __init__(self) -> None:
                from elasticsearch.serializer import JSONSerializer

                self.transport = type("T", (), {"serializer": JSONSerializer()})()

            def bulk(self, *args, body=None, **kwargs):
                lines = [ln for ln in str(body or "").split("\n") if ln.strip()]
                items = []
                i = 0
                while i < len(lines):
                    action = json_mod.loads(lines[i])
                    op = next(iter(action))
                    if op in ("index", "create", "update") and i + 1 < len(lines):
                        i += 2
                    else:
                        i += 1
                    items.append({op: {"_index": "test", "_id": "1", "status": 201}})
                return {"took": 1, "errors": False, "items": items}

        def fake_invoke(parser, parser_name, input_file, system_folder):
            from processor.parsers.stream_index import index_action_stream

            actions = (
                {"_index": "test-index", "_source": {"class_uid": 1001, "n": n}} for n in range(20)
            )
            ok, fail = index_action_stream(BulkStub(), actions, chunk_size=5)
            return ParserResult(
                success=True,
                parsed_data={"total_records": ok, "failed_records": fail},
            )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus_file = root / "sample.bin"
            corpus_file.write_bytes(b"FE_SYNTHETIC_STAGE_TIMING")
            work = root / "work"
            work.mkdir()
            item = CorpusItem(
                path=corpus_file,
                size_bytes=corpus_file.stat().st_size,
                decision=route_file(corpus_file),
            )
            # Force a registered parser name regardless of routing.
            with (
                patch("processor.testbed.runner._invoke_parse", side_effect=fake_invoke),
                patch.dict(
                    "os.environ",
                    {"TESTBED_SINK": "es-local", "TESTBED_STAGE_TIMING": "1"},
                    clear=False,
                ),
            ):
                row = run_one(
                    item,
                    salt=b"contoso-salt",
                    work_root=work,
                    cores=1,
                    timing_repeats=1,
                    warmup=False,
                    parser_name="registry",
                )
            self.assertEqual(row["status"], "COMPLETED")
            stages = row.get("stages")
            self.assertIsInstance(stages, dict)
            self.assertGreater(float(stages["bulk_ms"]), 0.0)
            self.assertEqual(stages["model"], "in_process")
            self.assertIsNone(stages["dump_ms"])


class TestbedRunHistoryTests(SimpleTestCase):
    """Per-run folders, --run-dir, latest pointer (#476 / Spec v2 ticket 1)."""

    def test_folder_git_sha_and_basename(self):
        from processor.testbed.run_history import folder_git_sha, run_folder_basename

        self.assertEqual(folder_git_sha("abc1234deadbee"), "abc1234deadb")
        self.assertEqual(folder_git_sha("ABCDEF0123456789"), "abcdef012345")
        self.assertEqual(folder_git_sha(""), "nogit")
        self.assertEqual(folder_git_sha(None), "nogit")
        self.assertEqual(folder_git_sha("not-a-sha"), "nogit")
        self.assertEqual(
            run_folder_basename(
                stamp="2026-12-13_120000", sink="es-local", git_sha="deadbeefcafe01"
            ),
            "2026-12-13_120000_es-local_deadbeefcafe",
        )
        self.assertEqual(
            run_folder_basename(stamp="2026-12-13_120000", sink="dry", git_sha=""),
            "2026-12-13_120000_dry_nogit",
        )

    def test_allocate_run_dir_collision_suffix(self):
        from processor.testbed.run_history import allocate_run_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = allocate_run_dir(
                root, stamp="2026-12-13_120000", sink="dry", git_sha="abc1234deadbee"
            )
            second = allocate_run_dir(
                root, stamp="2026-12-13_120000", sink="dry", git_sha="abc1234deadbee"
            )
            self.assertEqual(first.name, "2026-12-13_120000_dry_abc1234deadb")
            self.assertEqual(second.name, "2026-12-13_120000_dry_abc1234deadb-2")
            self.assertTrue(first.is_dir())
            self.assertTrue(second.is_dir())

    def test_resolve_run_dir_rejects_traversal_and_absolute(self):
        from processor.testbed.run_history import resolve_run_dir

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runs" / "ok").mkdir(parents=True)
            resolved = resolve_run_dir(root, "runs/ok")
            self.assertEqual(resolved, (root / "runs" / "ok").resolve())
            self.assertIsNone(resolve_run_dir(root, None))
            self.assertIsNone(resolve_run_dir(root, ""))
            with self.assertRaises(ValueError):
                resolve_run_dir(root, "../etc")
            with self.assertRaises(ValueError):
                resolve_run_dir(root, "/tmp/evil")
            with self.assertRaises(ValueError):
                resolve_run_dir(root, "not-under-runs")

    def test_point_latest_symlink_txt_and_refuse_directory(self):
        from processor.testbed.run_history import point_latest

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "runs" / "2026-12-13_120000_dry_abc1234deadb"
            run.mkdir(parents=True)
            link = point_latest(root, "runs/2026-12-13_120000_dry_abc1234deadb")
            self.assertTrue(link.is_symlink() or link.name == "latest.txt")
            if link.is_symlink():
                self.assertEqual(os.readlink(link), "runs/2026-12-13_120000_dry_abc1234deadb")
            # Stale latest.txt removed when symlink works.
            (root / "latest.txt").write_text("runs/stale\n", encoding="utf-8")
            point_latest(root, "runs/2026-12-13_120000_dry_abc1234deadb")
            if (root / "latest").is_symlink():
                self.assertFalse((root / "latest.txt").exists())

            # Refuse a real directory named latest.
            other = Path(tmp) / "other"
            other.mkdir()
            (other / "latest").mkdir()
            with self.assertRaises(FileExistsError):
                point_latest(other, "runs/anything")

    def test_finalize_with_run_dir_keeps_pass_json_and_flat_root(self):
        from processor.testbed.pipeline import finalize_passes

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flat = root / "testbed-results.json"
            flat.write_text('{"legacy":true}\n', encoding="utf-8")
            flat_bytes = flat.read_bytes()
            salt = root / "testbed-hash.salt"
            salt.write_bytes(b"y" * 32)
            salt_bytes = salt.read_bytes()

            run_rel = "runs/2026-12-13_120000_dry_abc1234deadb"
            run = root / run_rel
            run.mkdir(parents=True)
            row = _minimal_file_row(
                status="COMPLETED",
                error_class="",
                wall_time_ms=10.0,
                records_out=1,
            )
            pass_payload = {
                "schema_version": SCHEMA_VERSION,
                "generated_at": "2026-12-13T00:00:00Z",
                "git_sha": "abc1234deadb",
                "machine_cores": 4,
                "core_counts": [1],
                "timing_repeats": 1,
                "warmup": False,
                "sink": "dry",
                "corpus_file_count": 1,
                "pass_cores": 1,
                "limit": None,
                "files": [row],
                "skipped": [],
            }
            (run / "testbed-pass-1.json").write_text(json.dumps(pass_payload), encoding="utf-8")
            with patch(
                "processor.testbed.pipeline.corpus_fingerprint",
                return_value="b" * 16,
            ):
                payload = finalize_passes(results_dir=root, run_dir=run_rel)
            self.assertEqual(payload.get("corpus_file_count"), 1)
            self.assertTrue((run / "testbed-results.json").is_file())
            self.assertTrue((run / "testbed-scorecard.md").is_file())
            self.assertTrue((run / "testbed-pass-1.json").is_file())
            self.assertEqual(flat.read_bytes(), flat_bytes)
            self.assertEqual(salt.read_bytes(), salt_bytes)
            # rotate_previous skipped → no previous at root from this finalize.
            self.assertFalse((root / "testbed-results.previous.json").is_file())
            # Ticket 2: finished run folder appends one index row.
            index_path = root / "index.jsonl"
            self.assertTrue(index_path.is_file())
            rows = [
                json.loads(line)
                for line in index_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["folder"], run_rel)
            self.assertIsNone(rows[0]["limit"])
            self.assertTrue(rows[0]["successful"])


class TestbedRunIndexAndHistoryTests(SimpleTestCase):
    """Index append, history comparison, baseline_source (#477 / Spec v2 ticket 2)."""

    def _ok_row(self, **overrides):
        row = _minimal_file_row(
            status="COMPLETED",
            error_class="",
            structural_notes=[],
            wall_time_ms=10.0,
            records_out=1,
        )
        row.update(overrides)
        return row

    def _write_pass(self, run: Path, *, limit=None, sink="dry", files=None, git_sha="abc1234deadb"):
        pass_payload = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": "2026-12-13T00:00:00Z",
            "git_sha": git_sha,
            "machine_cores": 4,
            "core_counts": [1],
            "timing_repeats": 1,
            "warmup": False,
            "sink": sink,
            "corpus_file_count": len(files or [self._ok_row()]),
            "pass_cores": 1,
            "limit": limit,
            "files": files or [self._ok_row()],
            "skipped": [],
        }
        run.mkdir(parents=True, exist_ok=True)
        (run / "testbed-pass-1.json").write_text(json.dumps(pass_payload), encoding="utf-8")
        return pass_payload

    def test_index_appends_across_two_runs_and_skips_torn_line(self):
        from processor.testbed.pipeline import finalize_passes
        from processor.testbed.run_history import read_index_rows

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fp = "b" * 16
            env = {
                "TESTBED_RUN_STAMP": "2026-12-13T12:00:00",
                "TESTBED_RUN_TZ": "+0000",
            }
            for name, stamp in (
                ("runs/2026-12-13_120000_dry_abc1234deadb", "2026-12-13T12:00:00"),
                ("runs/2026-12-13_120100_dry_abc1234deadb", "2026-12-13T12:01:00"),
            ):
                self._write_pass(root / name, limit=3)
                with (
                    patch(
                        "processor.testbed.pipeline.corpus_fingerprint",
                        return_value=fp,
                    ),
                    patch.dict(
                        "os.environ",
                        {**env, "TESTBED_RUN_STAMP": stamp},
                        clear=False,
                    ),
                ):
                    finalize_passes(results_dir=root, run_dir=name)

            rows = read_index_rows(root)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["folder"], "runs/2026-12-13_120000_dry_abc1234deadb")
            self.assertEqual(rows[1]["folder"], "runs/2026-12-13_120100_dry_abc1234deadb")
            self.assertEqual(rows[0]["limit"], 3)
            self.assertEqual(rows[0]["corpus_fp"], fp)
            self.assertEqual(rows[0]["timestamp"], "2026-12-13T12:00:00+0000")

            # Torn last line is skipped by readers.
            index = root / "index.jsonl"
            with index.open("a", encoding="utf-8") as handle:
                handle.write('{"folder":"runs/torn"')
            torn_rows = read_index_rows(root)
            self.assertEqual(len(torn_rows), 2)
            self.assertTrue(all(r.get("folder") != "runs/torn" for r in torn_rows))

    def test_index_leak_check_rejects_pathish_before_write(self):
        from processor.testbed.run_history import (
            IndexLeakError,
            append_index_row,
            build_index_row,
            read_index_rows,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            row = build_index_row(
                sink="dry",
                cores=[1],
                repeats=1,
                limit=None,
                git_sha="abc1234",
                corpus_fp="c" * 16,
                files=1,
                failed=0,
                successful=True,
                folder="runs/ok",
                timestamp="2026-12-13T12:00:00+0000",
            )
            row["folder"] = "/Users/contoso/Evidence/runs/ok"
            with self.assertRaises(IndexLeakError):
                append_index_row(root, row)
            self.assertEqual(read_index_rows(root), [])
            self.assertFalse((root / "index.jsonl").exists())

    def test_compare_previous_picks_newest_matching_history(self):
        from processor.testbed.baseline import select_previous_run_ref
        from processor.testbed.run_history import append_index_row, build_index_row

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fp = "d" * 16
            current = "runs/2026-12-13_130000_dry_abc1234deadb"
            (root / current).mkdir(parents=True)

            def _seed(folder: str, *, successful: bool, corpus: str, sink: str, when: str):
                run = root / folder
                run.mkdir(parents=True, exist_ok=True)
                files = (
                    [self._ok_row()]
                    if successful
                    else [_minimal_file_row(status="FAILED", records_out=0)]
                )
                payload = _minimal_results(files=files)
                payload["generated_at"] = when
                payload["git_sha"] = "abc1234deadb"
                payload["sink"] = sink
                (run / "testbed-results.json").write_text(json.dumps(payload), encoding="utf-8")
                append_index_row(
                    root,
                    build_index_row(
                        sink=sink,
                        cores=[1],
                        repeats=1,
                        limit=None,
                        git_sha="abc1234deadb",
                        corpus_fp=corpus,
                        files=1,
                        failed=0 if successful else 1,
                        successful=successful,
                        folder=folder,
                        timestamp=when,
                    ),
                )
                return payload

            _seed(
                "runs/2026-12-13_120000_dry_abc1234deadb",
                successful=True,
                corpus=fp,
                sink="dry",
                when="2026-12-13T12:00:00Z",
            )
            newest = _seed(
                "runs/2026-12-13_122000_dry_abc1234deadb",
                successful=True,
                corpus=fp,
                sink="dry",
                when="2026-12-13T12:20:00Z",
            )
            # Newer failed + different corpus sit above the match; both are skipped.
            _seed(
                "runs/2026-12-13_123000_dry_abc1234deadb",
                successful=False,
                corpus=fp,
                sink="dry",
                when="2026-12-13T12:30:00Z",
            )
            _seed(
                "runs/2026-12-13_124000_dry_abc1234deadb",
                successful=True,
                corpus="e" * 16,
                sink="dry",
                when="2026-12-13T12:40:00Z",
            )
            _seed(
                current,
                successful=True,
                corpus=fp,
                sink="dry",
                when="2026-12-13T13:00:00Z",
            )

            ref, skipped = select_previous_run_ref(
                root,
                sink="dry",
                corpus_fp=fp,
                exclude_folder=current,
                use_history=True,
            )
            self.assertIsNotNone(ref)
            self.assertEqual(ref.kind, "previous_run")
            self.assertEqual(ref.generated_at, newest["generated_at"])
            self.assertGreaterEqual(skipped, 1)

    def test_compare_previous_flat_fallback_when_history_has_no_match(self):
        from processor.testbed.baseline import select_previous_run_ref
        from processor.testbed.run_history import append_index_row, build_index_row

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fp = "f" * 16
            # Index has only a different corpus — no match.
            other = root / "runs/2026-12-13_120000_dry_abc1234deadb"
            other.mkdir(parents=True)
            other_payload = _minimal_results(files=[self._ok_row()])
            other_payload["generated_at"] = "2026-12-13T12:00:00Z"
            other_payload["git_sha"] = "abc1234deadb"
            (other / "testbed-results.json").write_text(json.dumps(other_payload), encoding="utf-8")
            append_index_row(
                root,
                build_index_row(
                    sink="dry",
                    cores=[1],
                    repeats=1,
                    limit=None,
                    git_sha="abc1234deadb",
                    corpus_fp="0" * 16,
                    files=1,
                    failed=0,
                    successful=True,
                    folder="runs/2026-12-13_120000_dry_abc1234deadb",
                    timestamp="2026-12-13T12:00:00+0000",
                ),
            )

            flat = _minimal_results(files=[self._ok_row()])
            flat["generated_at"] = "2026-12-01T00:00:00Z"
            flat["git_sha"] = "cafebabe0001"
            (root / "testbed-results.json").write_text(json.dumps(flat), encoding="utf-8")

            ref, _skipped = select_previous_run_ref(
                root,
                sink="dry",
                corpus_fp=fp,
                exclude_folder="runs/current",
                use_history=True,
            )
            self.assertIsNotNone(ref)
            self.assertEqual(ref.generated_at, "2026-12-01T00:00:00Z")
            self.assertEqual(ref.git_sha, "cafebabe0001")

    def test_baseline_source_written_and_old_baseline_loads(self):
        from processor.testbed.baseline import (
            load_baseline,
            save_baseline,
            select_comparison_ref,
        )
        from processor.testbed.pipeline import finalize_passes
        from processor.testbed.schema_validate import load_schema, validate_results

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fp = "a" * 16
            run_rel = "runs/2026-12-13_140000_dry_abc1234deadb"
            self._write_pass(root / run_rel, limit=None)
            with (
                patch(
                    "processor.testbed.pipeline.corpus_fingerprint",
                    return_value=fp,
                ),
                patch.dict(
                    "os.environ",
                    {
                        "TESTBED_RUN_STAMP": "2026-12-13T14:00:00",
                        "TESTBED_RUN_TZ": "+0000",
                    },
                    clear=False,
                ),
            ):
                payload = finalize_passes(
                    results_dir=root,
                    run_dir=run_rel,
                    save_baseline_flag=True,
                )
            self.assertTrue(is_successful_run(payload))
            pin = baseline_path(root, sink="dry", corpus_fp=fp)
            self.assertTrue(pin.is_file())
            pinned = json.loads(pin.read_text(encoding="utf-8"))
            self.assertEqual(pinned["schema_version"], "1.4.0")
            self.assertEqual(
                pinned.get("baseline_source"),
                {
                    "run_folder": run_rel,
                    "generated_at": payload.get("generated_at"),
                    "git_sha": payload.get("git_sha"),
                },
            )
            schema = load_schema()
            self.assertEqual(validate_results(pinned, schema), [])

            # Old baseline without baseline_source still loads and is selected.
            old = _minimal_results(files=[self._ok_row()])
            old["generated_at"] = "2026-11-01T00:00:00Z"
            old["git_sha"] = "deadbeef0001"
            old_fp = "1" * 16
            save_baseline(root, old, sink="dry", corpus_fp=old_fp)
            loaded = load_baseline(root, sink="dry", corpus_fp=old_fp)
            self.assertIsNotNone(loaded)
            self.assertNotIn("baseline_source", loaded)
            ref, skipped, ignored = select_comparison_ref(root, sink="dry", corpus_fp=old_fp)
            self.assertEqual(ref.kind, "pinned_baseline")
            self.assertEqual(ref.generated_at, "2026-11-01T00:00:00Z")
            self.assertEqual(skipped, 0)
            self.assertFalse(ignored)

    def test_limit_present_in_pass_json(self):
        """Accumulate pass JSON records limit so finalize can index it."""
        if not SYNTH_PREFETCH.is_file():
            self.skipTest("synthetic prefetch fixture missing")

        class _OkResult:
            success = True
            error = None
            parsed_data = {"total_records": 3, "failed_records": 0}

        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            results = Path(tmp) / "results"
            run_rel = "runs/2026-12-13_150000_dry_abc1234deadb"
            corpus.mkdir()
            results.mkdir()
            (results / run_rel).mkdir(parents=True)
            shutil.copy(SYNTH_PREFETCH, corpus / "sample.pf")

            with (
                patch(
                    "processor.testbed.runner._invoke_parse",
                    return_value=_OkResult(),
                ),
                patch.dict("os.environ", {"TESTBED_MACHINE_CORES": "2"}, clear=False),
            ):
                payload = run_testbed(
                    corpus_dir=corpus,
                    results_dir=results,
                    cores_spec="1",
                    timing_repeats=1,
                    warmup=False,
                    accumulate=True,
                    limit=1,
                    run_dir=run_rel,
                )
            self.assertEqual(payload.get("limit"), 1)
            pass_path = results / run_rel / "testbed-pass-1.json"
            on_disk = json.loads(pass_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk.get("limit"), 1)

    def test_save_baseline_from_run_folder(self):
        from processor.testbed.baseline import (
            baseline_path,
            save_baseline_from_folder,
        )
        from processor.testbed.pipeline import run_testbed_safe
        from processor.testbed.run_history import append_index_row, build_index_row

        fp = "c" * 16
        run_rel = "runs/2026-12-13_160000_dry_abc1234deadb"
        good = _minimal_results(files=[self._ok_row()])
        good["generated_at"] = "2026-12-13T16:00:00Z"
        good["git_sha"] = "abc1234deadb"
        good["sink"] = "dry"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / run_rel
            run_dir.mkdir(parents=True)
            (run_dir / "testbed-results.json").write_text(json.dumps(good), encoding="utf-8")
            append_index_row(
                root,
                build_index_row(
                    sink="dry",
                    cores=[1],
                    repeats=1,
                    limit=None,
                    git_sha="abc1234deadb",
                    corpus_fp=fp,
                    files=1,
                    failed=0,
                    successful=True,
                    folder=run_rel,
                    timestamp="2026-12-13T16:00:00+0000",
                ),
            )

            path = save_baseline_from_folder(root, run_rel)
            self.assertTrue(path.is_file())
            pinned = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(
                pinned.get("baseline_source"),
                {
                    "run_folder": run_rel,
                    "generated_at": "2026-12-13T16:00:00Z",
                    "git_sha": "abc1234deadb",
                },
            )
            self.assertEqual(path, baseline_path(root, sink="dry", corpus_fp=fp))

            code, message = run_testbed_safe(
                corpus_dir=root / "missing-corpus",
                results_dir=root,
                save_baseline_from=run_rel,
            )
            self.assertEqual(code, 0)
            self.assertIn("Pinned baseline", message)

    def test_save_baseline_from_rejects_escape(self):
        from processor.testbed.baseline import save_baseline_from_folder

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                save_baseline_from_folder(root, "/etc/passwd")
            with self.assertRaises(ValueError):
                save_baseline_from_folder(root, "runs/../escape")

    def test_save_baseline_from_refuses_unsuccessful(self):
        from processor.testbed.baseline import save_baseline_from_folder
        from processor.testbed.run_history import append_index_row, build_index_row

        fp = "d" * 16
        run_rel = "runs/2026-12-13_170000_dry_bad000000001"
        bad = _minimal_results(files=[_minimal_file_row(status="FAILED", error_class="ValueError")])
        bad["sink"] = "dry"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / run_rel
            run_dir.mkdir(parents=True)
            (run_dir / "testbed-results.json").write_text(json.dumps(bad), encoding="utf-8")
            append_index_row(
                root,
                build_index_row(
                    sink="dry",
                    cores=[1],
                    repeats=1,
                    limit=None,
                    git_sha=None,
                    corpus_fp=fp,
                    files=1,
                    failed=1,
                    successful=False,
                    folder=run_rel,
                ),
            )
            with self.assertRaises(ValueError):
                save_baseline_from_folder(root, run_rel)


if __name__ == "__main__":
    unittest.main()
