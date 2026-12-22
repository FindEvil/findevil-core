"""ShellBags CLI default output is JSONL; CSV remains an explicit opt-in (#401).

Placed under processor/ so Django's manage.py test discovers it (shellitems/
and shellbags/ have no __init__.py). Synthetic data only — no real hives.
"""

from __future__ import annotations

import ast
import csv
import datetime
import io
import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.parsers.shellitems.shellbags import shellbags as shellbags_mod

_CSV_HEADER = (
    "BagPath,Slot,NodeSlot,MRUPosition,AbsolutePath,ShellType,Value,"
    "ChildBags,CreatedOn,ModifiedOn,AccessedOn,LastWriteTime,MFTEntry,"
    "MFTSequenceNumber,ExtensionBlockCount,FirstInteracted,LastInteracted,"
    "HasExplored,Miscellaneous"
)

_SHELLBAGS2ES = (
    Path(__file__).resolve().parent / "parsers" / "shellitems" / "shellbags" / "shellbags2es.py"
)


class _FakeShellItem:
    """Minimal shell item stand-in for CLI formatting paths."""

    def name(self) -> str:
        return "Documents"

    def type_name(self) -> str:
        return "Directory"


def _synthetic_shellbags(_reg=None):
    """Yield one synthetic BagMRU-shaped entry (placeholder paths only)."""
    ts = datetime.datetime(2024, 6, 15, 12, 0, 0)
    yield {
        "path": r"Desktop\My Computer\C:\Users\alice\Documents",
        "mtime": ts,
        "atime": ts,
        "crtime": ts,
        "source": r"BagMRU\0",
        "mft_entry": 1001,
        "mft_sequence": 1,
        "klwt": ts,
        "child_bags": 0,
        "shell_item": _FakeShellItem(),
        "mru_position": 0,
        "slot": 0,
    }


def _run_cli(argv: list[str]) -> tuple[int, str]:
    """Invoke shellbags.main() with argv; return (exit_code, stdout)."""
    buf = io.StringIO()
    fake_hive = MagicMock()
    fake_hive.is_truncated = False
    hive_cm = MagicMock()
    hive_cm.__enter__.return_value = fake_hive
    hive_cm.__exit__.return_value = False
    with (
        patch.object(shellbags_mod.sys, "argv", argv),
        patch.object(shellbags_mod, "get_shellbags", side_effect=_synthetic_shellbags),
        patch.object(shellbags_mod, "open_hive", return_value=hive_cm),
        patch("sys.stdout", buf),
    ):
        code = shellbags_mod.main()
    return code, buf.getvalue()


class ShellBagsCliDefaultJsonlTests(SimpleTestCase):
    def test_default_output_is_jsonl(self):
        with tempfile.NamedTemporaryFile(suffix=".dat") as hive:
            code, out = _run_cli(["shellbags.py", hive.name])

        self.assertEqual(code, 0)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, out)
        record = json.loads(lines[0])
        self.assertIsInstance(record, dict)
        self.assertEqual(record.get("class_uid"), 1001)
        self.assertIn("file", record)
        self.assertEqual(record["file"].get("name"), "Documents")

    def test_explicit_csv_keeps_header_and_columns(self):
        with tempfile.NamedTemporaryFile(suffix=".dat") as hive:
            code, out = _run_cli(["shellbags.py", hive.name, "-o", "csv"])

        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertGreaterEqual(len(lines), 2, out)
        self.assertEqual(lines[0], _CSV_HEADER)
        # Same column count as the header (Zimmerman-style layout unchanged).
        rows = list(csv.reader(io.StringIO(out)))
        self.assertGreaterEqual(len(rows), 2, out)
        self.assertEqual(len(rows[1]), len(rows[0]))

    def test_cli_default_and_help_say_jsonl_csv_for_analysts(self):
        """Default -o is jsonl; help marks csv as analysts-only."""
        buf = io.StringIO()
        with (
            patch.object(shellbags_mod.sys, "argv", ["shellbags.py", "--help"]),
            patch("sys.stdout", buf),
        ):
            with self.assertRaises(SystemExit) as raised:
                shellbags_mod.main()
        self.assertEqual(raised.exception.code, 0)
        help_text = buf.getvalue()
        help_flat = " ".join(help_text.split())
        self.assertIn("{csv,json,jsonl}", help_text)
        self.assertRegex(help_text, r"default:\s*jsonl")
        self.assertIn("analysts only", help_flat)

    def test_shellbags2es_still_passes_o_jsonl(self):
        """Product path unchanged: shellbags2es.py still invokes -o jsonl."""
        source = _SHELLBAGS2ES.read_text(encoding="utf-8")
        tree = ast.parse(source)
        found = False
        for node in ast.walk(tree):
            if not isinstance(node, ast.List):
                continue
            elts: list[str | None] = []
            for elt in node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    elts.append(elt.value)
                else:
                    elts.append(None)
            for i in range(len(elts) - 1):
                if elts[i] == "-o" and elts[i + 1] == "jsonl":
                    found = True
                    break
            if found:
                break
        self.assertTrue(
            found,
            "shellbags2es.py must still pass '-o', 'jsonl' to shellbags.py",
        )
        # Explicit argv form from the ticket / parent spec.
        self.assertIn("'-o', 'jsonl'", source)
