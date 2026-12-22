"""Tests for public-sample MFT stage-split speed check (#437)."""

from __future__ import annotations

import json
import tempfile
from datetime import datetime
from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from processor.testbed.mft_amplifier import amplify_mft_bytes, load_public_e2e_mft
from processor.testbed.mft_stage_speed import (
    STAGE_FULL_DRY,
    STAGE_PIPE,
    STAGE_RUST_ONLY,
    StageSample,
    _mib_s,
    _pack_stage_runs,
    _variance_note,
    allocate_run_dir,
    append_index_row,
    content_free_report,
    format_markdown,
    is_expected_stage_skip,
    main,
    measure_fixture,
    measure_pipe,
    measure_rust_only,
    point_latest,
    public_fixtures_fingerprint,
    resolve_fe_dump,
    run_check,
    stage_rows_pass_fail,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _fe_dump() -> Path | None:
    try:
        return resolve_fe_dump(REPO_ROOT)
    except FileNotFoundError:
        candidates = (
            Path("/usr/local/bin/fe-mft"),
            REPO_ROOT / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft",
        )
        for path in candidates:
            if path.is_file():
                return path
        return None


class MftStageSpeedUnitTests(SimpleTestCase):
    def test_mib_s_and_variance(self):
        self.assertAlmostEqual(_mib_s(10 * 1024 * 1024, 2.0), 5.0)
        self.assertEqual(_mib_s(100, 0.0), 0.0)
        note = _variance_note([1.0, 1.1, 0.9], 1.0)
        self.assertEqual(note["n"], 3.0)
        self.assertGreater(note["stdev_s"], 0.0)
        self.assertLess(note["rel_stdev"], 0.2)

    def test_pack_stage_runs_median_and_drift(self):
        runs = [
            StageSample(STAGE_PIPE, 1, 1.0, 10, 1024),
            StageSample(STAGE_PIPE, 1, 3.0, 10, 1024),
            StageSample(STAGE_PIPE, 1, 2.0, 10, 1024),
        ]
        packed = _pack_stage_runs(runs)
        self.assertEqual(packed["wall_s_median"], 2.0)
        self.assertEqual(packed["records"], 10)
        self.assertIn("variance", packed)
        with self.assertRaises(RuntimeError):
            _pack_stage_runs(
                [
                    StageSample(STAGE_PIPE, 1, 1.0, 10, 1024),
                    StageSample(STAGE_PIPE, 1, 1.0, 11, 1024),
                ]
            )

    def test_skipped_or_incomplete_stage_fails(self):
        unexpected = {
            "stage": STAGE_PIPE,
            "cores": 1,
            "skipped": True,
            "reason": "something else",
        }
        self.assertFalse(is_expected_stage_skip(unexpected))
        status, files, failed = stage_rows_pass_fail([{"stages": [unexpected]}])
        self.assertEqual(status, "fail")
        self.assertEqual(files, 1)
        self.assertEqual(failed, 1)

        status, _, failed = stage_rows_pass_fail(
            [{"stages": [{"stage": STAGE_RUST_ONLY, "cores": 1}]}]
        )
        self.assertEqual(status, "fail")
        self.assertEqual(failed, 1)

        status, _, failed = stage_rows_pass_fail(
            [{"stages": [{"stage": STAGE_RUST_ONLY, "cores": 1, "mib_s_median": 1.0}]}]
        )
        self.assertEqual(status, "pass")
        self.assertEqual(failed, 0)

    def test_main_exits_nonzero_on_fail(self):
        with mock.patch(
            "processor.testbed.mft_stage_speed.run_check",
            return_value={"pass_fail": "pass", "fixtures": []},
        ):
            self.assertEqual(main(["--no-write", "--markdown"]), 0)
        with mock.patch(
            "processor.testbed.mft_stage_speed.run_check",
            return_value={"pass_fail": "fail", "fixtures": []},
        ):
            self.assertEqual(main(["--no-write"]), 1)

    def test_allocate_run_dir_collision_and_latest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            when = datetime(2026, 12, 12, 8, 14, 0)
            first = allocate_run_dir(root, when=when, git_sha="abc1234")
            second = allocate_run_dir(root, when=when, git_sha="abc1234")
            self.assertTrue(first.is_dir())
            self.assertTrue(second.is_dir())
            self.assertNotEqual(first, second)
            self.assertTrue(second.name.endswith("-2"))
            pointer = point_latest(root, second)
            self.assertTrue(pointer.exists())
            append_index_row(
                root,
                {
                    "kind": "mft-stage-speed",
                    "folder": second.name,
                    "git_sha": "abc1234",
                },
            )
            lines = (root / "index.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            row = json.loads(lines[0])
            self.assertEqual(row["folder"], second.name)
            self.assertNotIn("path", row)

    def test_format_markdown_is_content_free(self):
        report = {
            "generated_at_local": "2026-12-12T08:14:00-00:00",
            "git_sha": "deadbeef",
            "repeats": 3,
            "cores": [1, 2, 4],
            "fixtures": [
                {
                    "label": "amplified-public-e2e-sample",
                    "bytes_in": 1024,
                    "sha256": "a" * 64,
                    "stages": [
                        {
                            "stage": STAGE_RUST_ONLY,
                            "cores": 1,
                            "mib_s_median": 30.0,
                            "wall_s_median": 0.03,
                            "records": 0,
                            "variance": {"rel_stdev": 0.01},
                        },
                        {
                            "stage": STAGE_FULL_DRY,
                            "cores": 1,
                            "mib_s_median": 16.7,
                            "wall_s_median": 0.06,
                            "records": 42,
                            "variance": {"rel_stdev": 0.02},
                        },
                    ],
                }
            ],
        }
        md = format_markdown(report)
        self.assertIn("How to read the stage split", md)
        self.assertIn("`rust_only`", md)
        self.assertIn("`pipe`", md)
        self.assertIn("`full_dry`", md)
        self.assertNotIn("`legacy_full`", md)
        self.assertIn("30.000", md)
        # Allowed placeholders only; synthetic ban token must not appear.
        self.assertIn("contoso", md)
        self.assertIn("WS-01", md)
        self.assertNotIn("CLIENT_TOKEN_SENTINEL", md)
        self.assertNotIn("@", md.split("generated_at_local")[0])


class MftStageSpeedIntegrationTests(SimpleTestCase):
    def test_rust_only_and_pipe_on_tiny_public_bytes(self):
        dump = _fe_dump()
        if dump is None:
            self.skipTest("fe-mft binary not built")
        source = load_public_e2e_mft(REPO_ROOT)
        # Keep the integration under a second: tiny tile (~8 KiB).
        tiny = amplify_mft_bytes(source, min(len(source) + 8 * 1024, 32 * 1024))
        with tempfile.TemporaryDirectory() as tmp:
            mft_path = Path(tmp) / "tiny.mft"
            mft_path.write_bytes(tiny)
            rust = measure_rust_only(dump, mft_path, threads=1)
            self.assertEqual(rust.stage, STAGE_RUST_ONLY)
            self.assertGreater(rust.wall_s, 0.0)
            pipe = measure_pipe(dump, mft_path, threads=1)
            self.assertEqual(pipe.stage, STAGE_PIPE)
            self.assertGreater(pipe.records, 0)
            self.assertGreater(pipe.wall_s, 0.0)

    def test_run_check_writes_dated_results(self):
        dump = _fe_dump()
        if dump is None:
            self.skipTest("fe-mft binary not built")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            results = tmp_path / "results"
            work = tmp_path / "work"
            amp_cache = tmp_path / "amp"
            report = run_check(
                repo_root=REPO_ROOT,
                results_root=results,
                amplified_cache_dir=amp_cache,
                work_root=work,
                target_bytes=16 * 1024,
                cores_list=[1],
                repeats=1,
                warmup=False,
                include_amplified=True,
                write_results=True,
            )
            self.assertEqual(report["kind"], "mft-stage-speed")
            self.assertEqual(report["issue"], 437)
            run_rel = report["run_dir"]
            run_dir = results / run_rel
            json_path = run_dir / "mft-stage-speed.json"
            self.assertTrue(json_path.is_file())
            self.assertTrue((run_dir / "mft-stage-speed.md").is_file())
            self.assertTrue((results / "index.jsonl").is_file())
            on_disk = json.loads(json_path.read_text(encoding="utf-8"))
            # On-disk report: basenames only, no absolute paths.
            self.assertEqual(on_disk.get("fe_mft_bin"), dump.name)
            self.assertNotIn("/", str(on_disk.get("fe_mft_bin") or ""))
            self.assertNotIn("results_json", on_disk)
            index_row = json.loads(
                (results / "index.jsonl").read_text(encoding="utf-8").strip().splitlines()[-1]
            )
            for key in (
                "sink",
                "corpus_fingerprint",
                "pass_fail",
                "files",
                "failed",
                "limit",
                "cores",
                "repeats",
                "git_sha",
                "folder",
            ):
                self.assertIn(key, index_row)
            self.assertEqual(index_row["sink"], "dry")
            self.assertEqual(index_row["pass_fail"], "pass")
            self.assertIsNone(index_row["limit"])
            fixture = report["fixtures"][0]
            stages = {row["stage"] for row in fixture["stages"]}
            self.assertEqual(stages, {STAGE_RUST_ONLY, STAGE_PIPE, STAGE_FULL_DRY})
            md = (run_dir / "mft-stage-speed.md").read_text(encoding="utf-8")
            self.assertIn("How to read the stage split", md)
            self.assertEqual(
                public_fixtures_fingerprint(report["fixtures"]),
                on_disk["corpus_fingerprint"],
            )
            cleaned = content_free_report(report)
            self.assertNotIn("results_json", cleaned)
            self.assertEqual(cleaned.get("fe_mft_bin"), dump.name)

    def test_measure_fixture_mocked_stages(self):
        """History packing works even when fe-mft binary is stubbed."""
        with tempfile.TemporaryDirectory() as tmp:
            mft_path = Path(tmp) / "x.mft"
            mft_path.write_bytes(b"FILE" + b"\x00" * 1020)
            sample = StageSample(STAGE_RUST_ONLY, 1, 0.5, 0, 1024)
            with (
                mock.patch(
                    "processor.testbed.mft_stage_speed.measure_rust_only",
                    return_value=sample,
                ),
                mock.patch(
                    "processor.testbed.mft_stage_speed.measure_pipe",
                    return_value=StageSample(STAGE_PIPE, 1, 0.6, 3, 1024),
                ),
                mock.patch(
                    "processor.testbed.mft_stage_speed.measure_full_dry",
                    return_value=StageSample(STAGE_FULL_DRY, 1, 1.0, 3, 1024),
                ),
            ):
                packed = measure_fixture(
                    label="synthetic",
                    mft_path=mft_path,
                    bin_path=Path(tmp) / "missing",
                    work_root=Path(tmp) / "work",
                    cores_list=[1],
                    repeats=2,
                    warmup=False,
                )
            self.assertEqual(packed["label"], "synthetic")
            self.assertEqual(len(packed["stages"]), 3)
            self.assertEqual(packed["stages"][0]["stage"], STAGE_RUST_ONLY)
