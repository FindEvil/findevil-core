"""CI guard: no new CSV interchange under backend/processor (#400 / #366)."""

from __future__ import annotations

from pathlib import Path

from django.test import SimpleTestCase

from processor.csv_interchange_guard import (
    CSV_INTERCHANGE_ALLOWLIST,
    scan_processor_tree,
    scan_source,
)

_PROCESSOR_ROOT = Path(__file__).resolve().parent


class CsvInterchangeGuardSelfTests(SimpleTestCase):
    """Synthetic snippets — prove the AST scanner flags the right patterns."""

    def test_flags_csv_dict_reader(self):
        hits = scan_source("import csv\ncsv.DictReader(f)\n")
        self.assertTrue(any("DictReader" in h.message for h in hits), hits)

    def test_flags_csv_reader(self):
        hits = scan_source("import csv\ncsv.reader(f)\n")
        self.assertTrue(any("csv.reader" in h.message for h in hits), hits)

    def test_flags_pandas_read_csv(self):
        hits = scan_source("import pandas as pd\npd.read_csv('x.csv')\n")
        self.assertTrue(any("read_csv" in h.message for h in hits), hits)

    def test_flags_from_csv_dict_reader(self):
        hits = scan_source("from csv import DictReader\nDictReader(f)\n")
        self.assertTrue(any("DictReader" in h.message for h in hits), hits)

    def test_flags_o_csv_list(self):
        hits = scan_source('cmd = ["tool", "-o", "csv", "input"]\n')
        self.assertTrue(any('"-o", "csv"' in h.message for h in hits), hits)

    def test_flags_fstring_o_csv_list(self):
        hits = scan_source('cmd = ["tool", f"-o", f"csv", "input"]\n')
        self.assertTrue(any('"-o", "csv"' in h.message for h in hits), hits)

    def test_flags_o_csv_single_token(self):
        hits = scan_source('cmd = ["tool", "-o csv"]\n')
        self.assertTrue(any('"-o csv"' in h.message for h in hits), hits)

    def test_flags_double_dash_csv_in_argv(self):
        hits = scan_source('cmd = ["tool", "--csv", "input"]\n')
        self.assertTrue(any('"--csv"' in h.message for h in hits), hits)

    def test_allows_csv_writer(self):
        hits = scan_source("import csv\ncsv.writer(sys.stdout)\n")
        self.assertEqual(hits, [])

    def test_allows_csv_dict_writer(self):
        hits = scan_source("import csv\ncsv.DictWriter(f, fieldnames=['a'])\n")
        self.assertEqual(hits, [])

    def test_comment_mentioning_csv_is_not_flagged(self):
        hits = scan_source("# csv.DictReader and -o csv must not trip this\nx = 1\n")
        self.assertEqual(hits, [])

    def test_argparse_csv_flag_string_is_not_flagged(self):
        """CLI opt-in ``--csv`` is not a subprocess argv list."""
        src = (
            "import argparse\n"
            "p = argparse.ArgumentParser()\n"
            "p.add_argument('-c', '--csv', action='store_true')\n"
        )
        self.assertEqual(scan_source(src), [])


class CsvInterchangeGuardRepoScan(SimpleTestCase):
    """Full-tree scan against the live tree + allowlist hygiene."""

    def test_repo_scan_has_no_forbidden_hits(self):
        forbidden, _stale = scan_processor_tree(_PROCESSOR_ROOT)
        self.assertEqual(
            forbidden,
            [],
            "CSV interchange outside the MFT #339 allowlist:\n"
            + "\n".join(f"  {h.path}:{h.lineno}: {h.message}" for h in forbidden),
        )

    def test_allowlist_entries_are_not_stale(self):
        _forbidden, stale = scan_processor_tree(_PROCESSOR_ROOT)
        self.assertEqual(
            stale,
            [],
            "Allowlisted path(s) no longer use CSV interchange — drop from "
            "CSV_INTERCHANGE_ALLOWLIST (#339 cleanup):\n" + "\n".join(f"  {p}" for p in stale),
        )

    def test_allowlist_is_mft_legacy_only(self):
        for entry in CSV_INTERCHANGE_ALLOWLIST:
            self.assertTrue(
                entry.startswith("parsers/mft/"),
                f"allowlist entry must be MFT legacy (#339): {entry}",
            )

    def test_stale_allowlist_detection_with_synthetic_root(self):
        """A fake allowlist entry with no CSV use is reported stale."""
        _forbidden, stale = scan_processor_tree(
            _PROCESSOR_ROOT,
            allowlist=frozenset({"csv_interchange_guard.py"}),
        )
        self.assertIn("csv_interchange_guard.py", stale)
