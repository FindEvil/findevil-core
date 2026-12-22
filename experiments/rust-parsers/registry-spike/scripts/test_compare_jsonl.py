#!/usr/bin/env python3
"""Unit tests for compare_jsonl (no sample downloads)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import compare_jsonl


class CompareKeyTests(unittest.TestCase):
    def test_normalize_leading_slash_and_separators(self) -> None:
        key = compare_jsonl.compare_key(
            {
                "key_path": "ROOT/A",
                "value_name": "v",
                "type": "REG_SZ",
                "sha256": "abc",
                "is_deleted": False,
            }
        )
        self.assertEqual(key[0], "\\ROOT\\A")
        self.assertEqual(key[1], "v")
        self.assertEqual(key[2], "REG_SZ")
        self.assertEqual(key[3], "abc")
        self.assertFalse(key[4])


class RequireThreeReadersTests(unittest.TestCase):
    def _write_group(self, out: Path, group: str, readers: list[str]) -> None:
        for name in readers:
            (out / f"{group}.{name}.jsonl").write_text(
                json.dumps(
                    {
                        "key_path": "\\A",
                        "value_name": "v",
                        "type": "REG_SZ",
                        "sha256": "0" * 64,
                        "is_deleted": False,
                        "deleted_kind": "",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

    def test_missing_reader_fails_without_allow_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self._write_group(out, "G", ["yarp", "fe-registry"])
            rc = compare_jsonl.main(
                ["--out-dir", str(out), "--groups", "G", "--report-md", str(out / "t.md")]
            )
            self.assertEqual(rc, 1)

    def test_allow_partial_accepts_two_readers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self._write_group(out, "G", ["yarp", "fe-registry"])
            rc = compare_jsonl.main(
                [
                    "--out-dir",
                    str(out),
                    "--groups",
                    "G",
                    "--allow-partial",
                    "--report-md",
                    str(out / "t.md"),
                ]
            )
            self.assertEqual(rc, 0)

    def test_all_three_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self._write_group(out, "G", ["yarp", "fe-registry", "notatin"])
            rc = compare_jsonl.main(
                ["--out-dir", str(out), "--groups", "G", "--report-md", str(out / "t.md")]
            )
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
