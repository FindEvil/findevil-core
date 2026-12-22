"""Tests for synthetic MFT fixtures + allowlist checker (#348)."""

from __future__ import annotations

import tempfile
from pathlib import Path

from django.test import SimpleTestCase

from processor.testbed.mft_fixtures.builder import (
    RECORD_SIZE,
    build_all_fixtures,
    build_record,
    fixture_specs,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
_FE_CANDIDATES = (
    Path("/usr/local/bin/fe-mft"),
    REPO_ROOT / "experiments" / "rust-parsers" / "target" / "release" / "fe-mft",
)


def _first_existing(paths: tuple[Path, ...]) -> Path | None:
    for path in paths:
        if path.is_file():
            return path
    return None


class MftFixtureBuilderTests(SimpleTestCase):
    def test_record_size_and_signatures(self):
        from processor.testbed.mft_fixtures.builder import RecordSpec

        file_rec = build_record(RecordSpec(index=1, signature=b"FILE"))
        self.assertEqual(len(file_rec), RECORD_SIZE)
        self.assertEqual(file_rec[:4], b"FILE")
        baad = build_record(RecordSpec(index=2, signature=b"BAAD", include_standard_info=False))
        self.assertEqual(baad[:4], b"BAAD")
        zero = build_record(RecordSpec(index=3, all_zero=True))
        self.assertEqual(zero, b"\x00" * RECORD_SIZE)

    def test_catalog_covers_required_edge_cases(self):
        names = set(fixture_specs())
        required = {
            "deleted_file",
            "deleted_directory",
            "broken_fixup",
            "baad_record",
            "bad_signature",
            "all_zero_slot",
            "dos_and_win32_names",
            "attribute_list_extension",
            "named_data_in_extension",
            "resident_and_nonresident_ads",
            "zero_and_invalid_filetimes",
            "subsecond_distinct_timestamps",
            "record_size_4096",
        }
        self.assertTrue(required.issubset(names), msg=f"missing {required - names}")

    def test_build_all_fixtures_writes_expected_sizes(self):
        from processor.testbed.mft_fixtures.builder import RECORD_SIZE_4K, fixture_record_sizes

        with tempfile.TemporaryDirectory() as tmp:
            paths = build_all_fixtures(Path(tmp))
            self.assertGreaterEqual(len(paths), 13)
            sizes = fixture_record_sizes()
            for name, path in paths.items():
                self.assertTrue(path.is_file(), name)
                size = path.stat().st_size
                rec = sizes.get(name, RECORD_SIZE)
                self.assertEqual(size % rec, 0, name)
                if name == "record_size_4096":
                    self.assertEqual(rec, RECORD_SIZE_4K)
                    self.assertGreaterEqual(size, RECORD_SIZE_4K * 8, name)
                else:
                    self.assertGreaterEqual(size, RECORD_SIZE * 6, name)


class MftFixtureFeParseTests(SimpleTestCase):
    """Every synthetic fixture must parse cleanly under ``fe-mft``."""

    def test_fe_mft_parses_every_fixture(self):
        fe = _first_existing(_FE_CANDIDATES)
        if fe is None:
            self.skipTest("fe-mft binary not built")

        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            paths = build_all_fixtures(Path(tmp))
            for name, path in sorted(paths.items()):
                proc = subprocess.run(
                    [str(fe), "-o", "csv", str(path)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"fe-mft failed on {name}: stderr_lines={len((proc.stderr or '').splitlines())}",
                )
                # Header + at least root/$MFT rows for most fixtures.
                lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
                self.assertGreaterEqual(len(lines), 2, msg=f"{name} produced no CSV")
