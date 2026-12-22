"""USN journal CLI default output is JSONL; CSV remains an explicit opt-in (#402).

Placed under processor/ so Django's manage.py test discovers it. Builds a tiny
synthetic USN_RECORD_V2 journal from the public Microsoft layout — no real
journals or client data.
"""

from __future__ import annotations

import json
import struct
import tempfile
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.usnjrnl import usnjrnl as usnjrnl_mod
from processor.parsers.usnjrnl.usn import USNParser

# CSV header written by usnjrnl.py --csv (unchanged).
_CSV_HEADER = "timestamp,filename,fileattr,reason"

# Public USN_RECORD_V2: RecordLength + 56-byte header + UTF-16LE FileName.
# https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2
_USN_REASON_FILE_CREATE = 0x100
_FILE_ATTRIBUTE_ARCHIVE = 0x20
_FILENAME_OFFSET_V2 = 60


def _build_usn_record_v2(filename: str = "readme.txt") -> bytes:
    """Pack one aligned USN_RECORD_V2 with placeholder metadata only."""
    filename_utf16 = filename.encode("utf-16-le")
    filename_length = len(filename_utf16)
    header_after_length = struct.pack(
        "<2H4Q4I2H",
        2,  # MajorVersion
        0,  # MinorVersion
        0x0001000000000064,  # FileReferenceNumber (seq 1, entry 100)
        0x0001000000000005,  # ParentFileReferenceNumber
        1000,  # Usn
        133000000000000000,  # TimeStamp (FILETIME)
        _USN_REASON_FILE_CREATE,
        0,  # SourceInfo
        0,  # SecurityId
        _FILE_ATTRIBUTE_ARCHIVE,
        filename_length,
        _FILENAME_OFFSET_V2,
    )
    unpadded = 4 + len(header_after_length) + filename_length
    padding = (8 - (unpadded % 8)) % 8
    record_length = unpadded + padding
    return (
        struct.pack("<I", record_length)
        + header_after_length
        + filename_utf16
        + (b"\x00" * padding)
    )


def _run_cli(argv: list[str]) -> None:
    """Invoke usnjrnl.main() with argv; treat clean sys.exit() as success."""
    with patch.object(usnjrnl_mod.sys, "argv", argv):
        try:
            usnjrnl_mod.main()
        except SystemExit as raised:
            # findNextRecord calls sys.exit() at end-of-journal.
            if raised.code not in (0, None):
                raise


class UsnJrnlCliDefaultJsonlTests(SimpleTestCase):
    def test_default_output_is_jsonl(self):
        journal = _build_usn_record_v2("readme.txt")
        with tempfile.TemporaryDirectory() as tmp:
            journal_path = Path(tmp) / "UsnJrnl_J"
            out_path = Path(tmp) / "out.jsonl"
            journal_path.write_bytes(journal)

            _run_cli(
                [
                    "usnjrnl.py",
                    "-f",
                    str(journal_path),
                    "-o",
                    str(out_path),
                ]
            )

            text = out_path.read_text(encoding="utf-8")
            lines = [ln for ln in text.splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1, text)
            record = json.loads(lines[0])
            self.assertIsInstance(record, dict)
            self.assertEqual(record.get("filename"), "readme.txt")
            self.assertIn("FILE_CREATE", record.get("reason", ""))
            self.assertIn("humanTimestamp", record)
            # Must not be the old pipe-delimited default.
            self.assertNotIn(" | ", text)

    def test_default_matches_explicit_jsonl_byte_for_byte(self):
        """No-flag output must match --jsonl on the same synthetic journal."""
        journal = _build_usn_record_v2("readme.txt")
        with tempfile.TemporaryDirectory() as tmp:
            journal_path = Path(tmp) / "UsnJrnl_J"
            default_out = Path(tmp) / "default.jsonl"
            jsonl_out = Path(tmp) / "explicit.jsonl"
            journal_path.write_bytes(journal)

            _run_cli(
                [
                    "usnjrnl.py",
                    "-f",
                    str(journal_path),
                    "-o",
                    str(default_out),
                ]
            )
            _run_cli(
                [
                    "usnjrnl.py",
                    "--jsonl",
                    "-f",
                    str(journal_path),
                    "-o",
                    str(jsonl_out),
                ]
            )

            self.assertEqual(
                default_out.read_bytes(),
                jsonl_out.read_bytes(),
            )

    def test_explicit_csv_keeps_header(self):
        journal = _build_usn_record_v2("readme.txt")
        with tempfile.TemporaryDirectory() as tmp:
            journal_path = Path(tmp) / "UsnJrnl_J"
            out_path = Path(tmp) / "out.csv"
            journal_path.write_bytes(journal)

            _run_cli(
                [
                    "usnjrnl.py",
                    "--csv",
                    "-f",
                    str(journal_path),
                    "-o",
                    str(out_path),
                ]
            )

            text = out_path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertGreaterEqual(len(lines), 2, text)
            self.assertEqual(lines[0], _CSV_HEADER)
            self.assertIn("readme.txt", lines[1])

    def test_help_fixes_body_and_outfile_strings(self):
        """--body/--outfile help fixed; --jsonl help states JSONL is the default."""
        buf = StringIO()
        with (
            patch.object(usnjrnl_mod.sys, "argv", ["usnjrnl.py", "--help"]),
            patch("sys.stdout", buf),
        ):
            with self.assertRaises(SystemExit) as raised:
                usnjrnl_mod.main()
        self.assertEqual(raised.exception.code, 0)
        help_text = buf.getvalue()
        self.assertIn("bodyfile", help_text.lower())
        self.assertIn("Write output to this file", help_text)
        # --body must not still claim comma-separated (that string is --csv's).
        body_help = help_text.split("--csv")[0]
        self.assertNotIn("comma-separated", body_help)
        self.assertIn("default when no mode flag is given", help_text)

    def test_usn_py_still_passes_ocsf(self):
        """Product path unchanged: USNParser.parse builds a command with --ocsf."""
        captured: list[list[str]] = []

        def fake_run_command(cmd: list[str]) -> None:
            captured.append(list(cmd))
            out_path = Path(cmd[cmd.index("-o") + 1])
            out_path.write_text("{}\n", encoding="utf-8")

        parser = USNParser()
        # Path shape USNParser.parse expects: .../media/<case>/<system>/...
        input_file = Path("/tmp/media/Acme/WS-01/raw/UsnJrnl_J")
        with (
            patch("processor.parsers.usnjrnl.usn.run_command", side_effect=fake_run_command),
            patch.object(
                parser,
                "process_to_elasticsearch",
                return_value=(True, {"total_records": 0}),
            ),
        ):
            result = parser.parse(input_file, Path("/tmp/unused-out.jsonl"))

        self.assertTrue(result.success)
        self.assertEqual(len(captured), 1, captured)
        argv = captured[0]
        self.assertIn("--ocsf", argv)
        self.assertIn("-f", argv)
        self.assertEqual(argv[argv.index("-f") + 1], str(input_file))
