"""Unit tests for testbed public-sample manifest + fetch (#387)."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from processor.testbed.public_samples.fetch import (
    MANIFEST_PATH,
    blob_path,
    contained_join,
    ensure_sample,
    fetch_all,
    load_manifest,
    require_https_url,
    stage_corpus,
)
from processor.testbed.public_samples.report import (
    OVERHEAD_MAX,
    build_report,
    capture_exceptions,
    merge_result_docs,
    overhead_rows,
    stage_table,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class ManifestTest(unittest.TestCase):
    def test_manifest_loads_and_has_required_fields(self) -> None:
        doc = load_manifest()
        self.assertGreaterEqual(len(doc["samples"]), 8)
        sources = doc["sources"]
        self.assertEqual(
            sources["plaso"]["commit"],
            "34d63daad1beee52006f93de75ff17934700e3af",
        )
        self.assertEqual(
            sources["dfir_artifact_museum"]["commit"],
            "b26e860e0168a47870da9ce8e7681b87691c7ab7",
        )
        ids = {s["id"] for s in doc["samples"]}
        for required in (
            "plaso-mft",
            "plaso-system",
            "plaso-ntuser",
            "plaso-example-lnk",
            "plaso-webcachev01",
            "plaso-usnjrnl-raw",
            "plaso-ual-systemidentity",
            "plaso-evtx-system",
        ):
            self.assertIn(required, ids)
        for sample in doc["samples"]:
            self.assertRegex(sample["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(sample["url"].startswith("https://"))
            self.assertTrue(sample["license"])
            self.assertTrue(sample["commit"])
            self.assertTrue(sample["stage_corpus_name"])

    def test_manifest_path_is_committed_json(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file())
        raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertIn("samples", raw)

    def test_synthetic_only_list_present(self) -> None:
        doc = load_manifest()
        names = " ".join(x["parser"] for x in doc.get("synthetic_only_parsers") or [])
        self.assertIn("usn", names)
        self.assertIn("mplog", names)


class FetchStageTest(unittest.TestCase):
    def test_ensure_sample_verifies_hash_and_caches(self) -> None:
        payload = b"public-sample-bytes-for-stage-split"
        digest = hashlib.sha256(payload).hexdigest()
        sample = {
            "id": "unit-fixture",
            "url": "https://example.test/unit-fixture",
            "sha256": digest,
            "license": "Apache-2.0",
            "commit": "deadbeef",
            "stage_corpus_name": "UNIT.BIN",
        }

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(url, timeout=180):  # noqa: ARG001
            return _Resp(payload)

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            path = ensure_sample(sample, cache, opener=opener)
            self.assertTrue(path.is_file())
            self.assertEqual(path.read_bytes(), payload)

            # Second call should use cache (opener must not be needed).
            def boom(*_a, **_k):
                raise AssertionError("should not re-download")

            path2 = ensure_sample(sample, cache, opener=boom)
            self.assertEqual(path2, path)

    def test_ensure_sample_rejects_bad_hash(self) -> None:
        payload = b"wrong-bytes"
        sample = {
            "id": "bad-hash",
            "url": "https://example.test/bad",
            "sha256": "0" * 64,
            "license": "MIT",
            "commit": "abc",
            "stage_corpus_name": "BAD.BIN",
        }

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(url, timeout=180):  # noqa: ARG001
            return _Resp(payload)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                ensure_sample(sample, Path(tmp), opener=opener)

    def test_stage_corpus_uses_stage_names(self) -> None:
        payload = b"stage-me"
        digest = hashlib.sha256(payload).hexdigest()
        sample = {
            "id": "stage-one",
            "url": "https://example.test/stage-one",
            "sha256": digest,
            "license": "Apache-2.0",
            "commit": "cafebabe",
            "stage_corpus_name": "SYSTEM",
        }
        manifest = {
            "sources": {},
            "samples": [sample],
            "synthetic_only_parsers": [],
        }

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(url, timeout=180):  # noqa: ARG001
            return _Resp(payload)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = root / "cache"
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            fetch_all(
                cache,
                manifest_path=manifest_path,
                opener=opener,
            )
            corpus = stage_corpus(
                cache,
                manifest_path=manifest_path,
                link=False,
            )
            staged = corpus / "SYSTEM"
            self.assertTrue(staged.is_file())
            self.assertEqual(staged.read_bytes(), payload)

    def test_contained_join_rejects_parent_and_absolute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cache"
            root.mkdir()
            with self.assertRaises(ValueError):
                contained_join(root, "../escape", label="sample id")
            with self.assertRaises(ValueError):
                contained_join(root, "/tmp/escape", label="sample id")
            with self.assertRaises(ValueError):
                blob_path(root, "../escape")
            kept = contained_join(root, "$LogFile", label="stage_corpus_name")
            self.assertEqual(kept, root.resolve() / "$LogFile")

    def test_stage_corpus_rejects_escape_name(self) -> None:
        payload = b"escape"
        digest = hashlib.sha256(payload).hexdigest()
        sample = {
            "id": "escape-one",
            "url": "https://example.test/escape-one",
            "sha256": digest,
            "license": "Apache-2.0",
            "commit": "cafebabe",
            "stage_corpus_name": "../outside",
        }
        manifest = {"sources": {}, "samples": [sample], "synthetic_only_parsers": []}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(ValueError):
                stage_corpus(root / "cache", manifest_path=manifest_path, link=False)

    def test_ensure_sample_rejects_non_https_url(self) -> None:
        sample = {
            "id": "plain-http",
            "url": "http://example.test/plain",
            "sha256": "0" * 64,
            "license": "MIT",
            "commit": "abc",
            "stage_corpus_name": "PLAIN.BIN",
        }

        def opener(*_a, **_k):
            raise AssertionError("non-https URL must be rejected before fetch")

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                ensure_sample(sample, Path(tmp), opener=opener)
        with self.assertRaises(ValueError):
            require_https_url("file:///tmp/sample")
        self.assertEqual(
            require_https_url("https://example.test/ok"),
            "https://example.test/ok",
        )


class ReportTest(unittest.TestCase):
    def _doc(
        self,
        *,
        mft_wall: float,
        system_wall: float,
        dump_ms: float,
        bulk_ms: float,
        other_pct: float,
        mft_csv_dump_ms: float | None = None,
        mft_csv_wall: float | None = None,
    ) -> dict:
        mft_size = 100
        system_size = 200
        # Default mft (ocsf-bulk): dump-heavy by design; not used for the csv oracle.
        mft_stages = {
            "model": "stream_child",
            "wall_ms": 2000.0,
            "dump_ms": dump_ms * 10.0,
            "map_ms": 200.0,
            "bulk_ms": bulk_ms,
            "other_ms": 100.0,
            "child_cpu_ms": 10.0,
            "dump_pct": 60.0,
            "map_pct": 10.0,
            "bulk_pct": 15.0,
            "other_pct": other_pct,
            "files": 1,
            "small_sample": False,
        }
        csv_dump = dump_ms if mft_csv_dump_ms is None else mft_csv_dump_ms
        # mft-csv: map-heavy CSV path; dump oracle compares this to standalone -o csv.
        mft_csv_stages = {
            "model": "stream_child",
            "wall_ms": 2000.0,
            "dump_ms": csv_dump,
            "map_ms": 1200.0,
            "bulk_ms": bulk_ms,
            "other_ms": 100.0,
            "child_cpu_ms": 10.0,
            "dump_pct": 20.0,
            "map_pct": 60.0,
            "bulk_pct": 15.0,
            "other_pct": other_pct,
            "files": 1,
            "small_sample": False,
        }
        csv_wall = mft_wall if mft_csv_wall is None else mft_csv_wall
        registry_stages = {
            "model": "in_process",
            "wall_ms": 1500.0,
            "dump_ms": None,
            "map_ms": 1400.0,
            "bulk_ms": 50.0,
            "other_ms": 50.0,
            "child_cpu_ms": 0.0,
            "dump_pct": None,
            "map_pct": 93.3,
            "bulk_pct": 3.3,
            "other_pct": 3.3,
            "files": 1,
            "small_sample": False,
        }
        return {
            "files": [
                {
                    "parser": "mft",
                    "cores": 1,
                    "size_bytes": mft_size,
                    "status": "COMPLETED",
                    "wall_time_ms": mft_wall,
                    "stages": mft_stages,
                },
                {
                    "parser": "mft-csv",
                    "cores": 1,
                    "size_bytes": mft_size,
                    "status": "COMPLETED",
                    "wall_time_ms": csv_wall,
                    "stages": mft_csv_stages,
                },
                {
                    "parser": "registry",
                    "cores": 1,
                    "size_bytes": system_size,
                    "status": "COMPLETED",
                    "wall_time_ms": system_wall,
                    "stages": registry_stages,
                },
            ],
            "summaries": [
                {
                    "detected_type": "mft",
                    "parser": "mft",
                    "cores": 1,
                    "stages": mft_stages,
                },
                {
                    "detected_type": "mft",
                    "parser": "mft-csv",
                    "cores": 1,
                    "stages": mft_csv_stages,
                },
                {
                    "detected_type": "mft",
                    "parser": "mft",
                    "cores": 8,
                    "stages": mft_stages,
                },
                {
                    "detected_type": "mft",
                    "parser": "mft-csv",
                    "cores": 8,
                    "stages": mft_csv_stages,
                },
                {
                    "detected_type": "registry_hive",
                    "parser": "registry",
                    "cores": 1,
                    "stages": {
                        "model": "in_process",
                        "files": 1,
                        "wall_ms": 1500.0,
                        "dump_pct": None,
                        "map_pct": 93.3,
                        "bulk_pct": 3.3,
                        "other_pct": 3.3,
                        "small_sample": False,
                    },
                },
            ],
        }

    def test_report_passes_when_gates_hold(self) -> None:
        dry = self._doc(
            mft_wall=1000.0, system_wall=1000.0, dump_ms=400.0, bulk_ms=10.0, other_pct=5.0
        )
        es = self._doc(
            mft_wall=1100.0, system_wall=1100.0, dump_ms=400.0, bulk_ms=40.0, other_pct=5.0
        )
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="ok",
            dry=dry,
            es_local=es,
            ab_off=dry,
            ab_on=self._doc(
                mft_wall=1010.0, system_wall=1010.0, dump_ms=400.0, bulk_ms=10.0, other_pct=5.0
            ),
            standalone_median_ms=400.0,
            mft_size=100,
            system_size=200,
            git_sha="abc123",
        )
        self.assertTrue(ok)
        self.assertIn("**PASS** — MFT dump oracle", markdown)
        self.assertIn("mft-csv", markdown.split("## MFT dump oracle")[1].split("## Sink")[0])
        self.assertIn("**PASS** — Sink oracle", markdown)
        self.assertIn("**PASS** — Overhead A/B on plaso MFT", markdown)
        self.assertIn("| none |", markdown)
        self.assertNotIn("| — | — | — | — | — | — | — | — | — | — |", markdown.split("## Dry")[1])

    def test_overhead_noise_band_passes_when_gate_inside_noise(self) -> None:
        """Ryan Mac shape: ~2.17% median with ~1.8% off-side MAD → PASS, gate stays 2%."""
        off_walls = [890.861, 886.94, 823.273, 831.758, 833.426]
        on_walls = [863.372, 827.434, 843.992, 853.613, 851.523]
        off_doc = {
            "files": [
                {
                    "parser": "mft",
                    "cores": 1,
                    "size_bytes": 100,
                    "status": "COMPLETED",
                    "wall_time_ms": w,
                }
                for w in off_walls
            ]
        }
        on_doc = {
            "files": [
                {
                    "parser": "mft",
                    "cores": 1,
                    "size_bytes": 100,
                    "status": "COMPLETED",
                    "wall_time_ms": w,
                }
                for w in on_walls
            ]
        }
        _lines, overheads, gates, _notes = overhead_rows(
            off_doc,
            on_doc,
            mft_size=100,
            system_size=200,
            method_note="unit",
        )
        self.assertAlmostEqual(overheads["MFT:mft"] or 0.0, 0.0217, places=3)
        self.assertGreater(overheads["MFT:mft"] or 0.0, OVERHEAD_MAX)
        self.assertTrue(gates["MFT:mft"])

    def test_overhead_fails_when_clearly_above_noise(self) -> None:
        off_doc = {
            "files": [
                {
                    "parser": "mft",
                    "cores": 1,
                    "size_bytes": 100,
                    "status": "COMPLETED",
                    "wall_time_ms": 1000.0,
                }
            ]
            * 5
        }
        on_doc = {
            "files": [
                {
                    "parser": "mft",
                    "cores": 1,
                    "size_bytes": 100,
                    "status": "COMPLETED",
                    "wall_time_ms": 1100.0,
                }
            ]
            * 5
        }
        _lines, overheads, gates, _notes = overhead_rows(
            off_doc,
            on_doc,
            mft_size=100,
            system_size=200,
            method_note="unit",
        )
        self.assertAlmostEqual(overheads["MFT:mft"] or 0.0, 0.10, places=5)
        self.assertFalse(gates["MFT:mft"])

    def test_dump_oracle_uses_mft_csv_not_ocsf_bulk(self) -> None:
        """ocsf-bulk dump ≫ csv standalone must not fail the oracle when mft-csv matches."""
        dry = self._doc(
            mft_wall=1000.0,
            system_wall=1000.0,
            dump_ms=45.0,
            bulk_ms=10.0,
            other_pct=5.0,
            mft_csv_dump_ms=45.0,
        )
        # Sanity: default mft dump is 10x the csv dump in _doc.
        self.assertEqual(dry["files"][0]["stages"]["dump_ms"], 450.0)
        self.assertEqual(dry["files"][1]["stages"]["dump_ms"], 45.0)
        es = self._doc(
            mft_wall=1100.0, system_wall=1100.0, dump_ms=45.0, bulk_ms=40.0, other_pct=5.0
        )
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="ok",
            dry=dry,
            es_local=es,
            ab_off=dry,
            ab_on=self._doc(
                mft_wall=1010.0, system_wall=1010.0, dump_ms=45.0, bulk_ms=10.0, other_pct=5.0
            ),
            standalone_median_ms=48.6,
            mft_size=100,
            system_size=200,
            git_sha="abc123",
        )
        self.assertTrue(ok, markdown)
        self.assertIn("**PASS** — MFT dump oracle", markdown)
        self.assertIn("FE mft-csv dump 45.0 ms", markdown)
        self.assertIn("ocsf-bulk dump 450.0 ms", markdown)

    def test_report_fails_capture_and_lists_reason(self) -> None:
        dry = self._doc(
            mft_wall=1000.0, system_wall=1000.0, dump_ms=400.0, bulk_ms=10.0, other_pct=40.0
        )
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="ok",
            dry=dry,
            es_local=None,
            ab_off=None,
            ab_on=None,
            standalone_median_ms=None,
            mft_size=100,
            system_size=200,
            git_sha="abc123",
        )
        self.assertFalse(ok)
        self.assertIn("other is 40.0% of wall", markdown)
        self.assertIn("**FAIL** — Capture exceptions", markdown)

    def test_empty_dry_names_missing_step_and_capture_error(self) -> None:
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="ok",
            dry=None,
            es_local=None,
            ab_off=None,
            ab_on=None,
            standalone_median_ms=None,
            mft_size=100,
            system_size=200,
            git_sha="abc123",
            step_notes={
                "dry": "dry-cores-1 failed: no testbed-results.json",
                "es_local": "es-local step produced no testbed-results.json",
            },
        )
        self.assertFalse(ok)
        self.assertIn("dry-cores-1 failed", markdown)
        self.assertIn("no rows were captured", markdown)
        self.assertIn("**BLOCKED** — Capture exceptions", markdown)
        self.assertIn("blocked by upstream", markdown)
        self.assertIn("_Empty: dry-cores-1 failed", markdown)

    def test_capture_zero_gated_without_data_is_error_not_vacuous_fail(self) -> None:
        lines, gated, misses, detail = capture_exceptions(None)
        self.assertEqual(gated, 0)
        self.assertEqual(misses, 0)
        self.assertTrue(detail.startswith("error: no rows were captured"))
        self.assertTrue(any("no rows were captured" in line for line in lines))

    def test_merge_cores_one_and_all(self) -> None:
        dry1 = self._doc(
            mft_wall=1000.0, system_wall=1000.0, dump_ms=400.0, bulk_ms=10.0, other_pct=5.0
        )
        # Simulate cores=all as 8 by rewriting cores on a copy.
        dry_all = json.loads(json.dumps(dry1))
        for row in dry_all["files"]:
            row["cores"] = 8
        for row in dry_all["summaries"]:
            row["cores"] = 8
        dry_all["core_counts"] = [8]
        merged = merge_result_docs([dry1, dry_all])
        assert merged is not None
        cores = {int(row["cores"]) for row in merged["summaries"]}
        self.assertEqual(cores, {1, 8})

    def test_fixture_results_selftest_tables_non_empty(self) -> None:
        """CI dry-run: report generator on fixture results cannot emit empty tables."""
        fixtures = Path(__file__).resolve().parent / "testbed" / "public_samples" / "fixtures"
        dry = json.loads((fixtures / "dry_ok.json").read_text(encoding="utf-8"))
        es = json.loads((fixtures / "es_ok.json").read_text(encoding="utf-8"))
        ab_off = json.loads((fixtures / "ab_off.json").read_text(encoding="utf-8"))
        ab_on = json.loads((fixtures / "ab_on.json").read_text(encoding="utf-8"))
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="fixture",
            dry=dry,
            es_local=es,
            ab_off=ab_off,
            ab_on=ab_on,
            standalone_median_ms=400.0,
            mft_size=100,
            system_size=200,
            git_sha="fixture",
        )
        self.assertTrue(ok, markdown)
        dry_section = markdown.split("## Dry stage split")[1].split("## es-local")[0]
        self.assertIn("| mft |", dry_section)
        self.assertNotIn("_Empty:", dry_section)
        # Empty fixture must name the missing step instead of silent dashes only.
        empty_lines = stage_table(None, empty_reason="fixture step dry produced nothing")
        self.assertTrue(any("fixture step dry produced nothing" in line for line in empty_lines))

    def test_zero_file_corpus_results_must_error(self) -> None:
        """CI dry-run: corpus_file_count 0 / empty files cannot look like a real table."""
        zero = {
            "schema_version": "1.4.0",
            "corpus_file_count": 0,
            "files": [],
            "summaries": [],
            "core_counts": [1],
            "sink": "dry",
        }
        markdown, ok = build_report(
            fetch_ok=True,
            fetch_note="ok",
            dry=zero,
            es_local=zero,
            ab_off=zero,
            ab_on=zero,
            standalone_median_ms=None,
            mft_size=100,
            system_size=200,
            git_sha="zero",
            step_notes={"dry": "Starting pass: 0 file-steps (broken corpus symlinks)"},
        )
        self.assertFalse(ok)
        self.assertIn("0 file-steps", markdown)
        self.assertIn("**BLOCKED** — Capture exceptions", markdown)
        self.assertIn("blocked by upstream", markdown)
        self.assertIn("_Empty:", markdown)

    def test_scripts_testbed_never_wipes_pass_json(self) -> None:
        """#476: no automatic deletion of testbed-pass-*.json (kept per run folder)."""
        text = (REPO_ROOT / "scripts" / "testbed").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"rm -f .*testbed-pass-\*\.json")
        # Still must not expand an empty FINAL_DEPS array under set -u.
        self.assertNotRegex(text, r"\$\{FINAL_DEPS\[@\]\}")
        self.assertNotRegex(text, r'"\$\{FINAL_DEPS\[@\]\}"')
        self.assertIn("TESTBED_RUN_DIR", text)
        self.assertIn("trap on_exit EXIT", text)


if __name__ == "__main__":
    unittest.main()
