"""Prefetch parser tests (synthetic fixtures only)."""

from __future__ import annotations

import io
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from django.conf import settings
from django.test import SimpleTestCase

import processor.parsers.prefetch.prefetch as prefetch_mod
from processor.parsers.prefetch.prefetch import (
    get_windows_version,
    output_ocsf,
    parse_file,
    record_to_ocsf,
)
from processor.parsers.prefetch.prefetch2es import (
    PrefetchParser,
    collect_prefetch_stdout,
)

PREFETCH_PY = Path(__file__).resolve().parent / "prefetch.py"
PREFETCH_YAML = Path(__file__).resolve().parent / "prefetch.yaml"
SYNTH = Path(__file__).resolve().parents[4] / "tests" / "fixtures" / "synthetic" / "prefetch2es"
PUBLIC_WIN7_PF = (
    Path(__file__).resolve().parents[4]
    / "tests"
    / "fixtures"
    / "public"
    / "prefetch"
    / "CMD.EXE-4A81B364.pf"
)
# Confirmed from the committed MIT Win7 sample via libscca (slot 0 only).
WIN7_OCSF_TIME_MS = 1452976002000


def _fake_popen(stdout_text: str, *, returncode: int = 0, stderr_text: str = ""):
    """Build a subprocess.Popen mock that writes stderr to the given handle."""

    def factory(cmd, **kwargs):
        err_handle = kwargs.get("stderr")
        if err_handle is not None and stderr_text:
            err_handle.write(stderr_text)
            err_handle.flush()
        proc = MagicMock()
        proc.stdout = io.StringIO(stdout_text)
        proc.returncode = returncode
        proc.poll.return_value = returncode
        proc.wait.return_value = returncode
        return proc

    return factory


class PrefetchOcsfTests(SimpleTestCase):
    def test_format_version_31_is_windows_11(self):
        self.assertEqual(get_windows_version(31), "Windows 11")

    def test_run_time_converts_as_utc_not_local(self):
        entry = {
            "prefetch_hash": "ABCD1234",
            "run_count": "1",
            "version": "Windows 11",
            "loaded_dll_count": 0,
            "loaded_dlls": [],
            "file_metrics_count": 0,
            "file_metrics": [],
            "total_block_count": "N/A",
            "directories": {"count": 0, "paths": []},
        }
        ocsf = record_to_ocsf(
            "NOTEPAD.EXE",
            "2024-01-02 10:51:26",
            entry,
            "/path/to/NOTEPAD.EXE-ABCD1234.pf",
        )
        self.assertIsNotNone(ocsf)
        expected = int(datetime(2024, 1, 2, 10, 51, 26, tzinfo=timezone.utc).timestamp() * 1000)
        self.assertEqual(ocsf["time"], expected)


class PrefetchScannerTests(SimpleTestCase):
    def test_scanner_matches_uppercase_pf_extension(self):
        config = yaml.safe_load(PREFETCH_YAML.read_text(encoding="utf-8"))
        pattern = re.compile(config["pattern"])
        self.assertTrue(pattern.search("NOTEPAD.EXE-ABCD1234.pf"))
        self.assertTrue(pattern.search("NOTEPAD.EXE-ABCD1234.PF"))


class PrefetchCliTests(SimpleTestCase):
    def test_cli_exits_nonzero_when_file_is_not_prefetch(self):
        junk = SYNTH / "not_prefetch.pf"
        result = subprocess.run(
            [sys.executable, str(PREFETCH_PY), "--ocsf", "-f", str(junk)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_win7_public_fixture_ocsf_emits_one_line(self):
        """AC1: format-23 sample exits 0 with one OCSF line at the confirmed time."""
        if not PUBLIC_WIN7_PF.is_file():
            self.skipTest(f"public Win7 fixture missing: {PUBLIC_WIN7_PF}")
        result = subprocess.run(
            [sys.executable, str(PREFETCH_PY), "--ocsf", "-f", str(PUBLIC_WIN7_PF)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = [ln for ln in result.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1, result.stdout)
        event = json.loads(lines[0])
        self.assertEqual(event["time"], WIN7_OCSF_TIME_MS)
        self.assertEqual(event["process"]["name"], "CMD.EXE")

    def test_win7_public_fixture_json_last_run_times_length_one(self):
        """AC2: --json / parse keeps a single last_run_times slot for format 23."""
        if not PUBLIC_WIN7_PF.is_file():
            self.skipTest(f"public Win7 fixture missing: {PUBLIC_WIN7_PF}")
        prefetch_mod.output.clear()
        parsed = parse_file(str(PUBLIC_WIN7_PF), False)
        self.assertIsNotNone(parsed)
        entry = parsed["CMD.EXE"]
        self.assertEqual(len(entry["last_run_times"]), 1)
        self.assertEqual(entry["last_run_times"][0], "2016-01-16 20:26:42")
        self.assertEqual(entry["run_count"], "2")
        self.assertEqual(entry["prefetch_hash"], "4A81B364")
        self.assertEqual(entry["version"], "Windows Vista/Windows 7")
        self.assertGreater(entry["loaded_dll_count"], 0)
        self.assertGreater(len(entry["loaded_dlls"]), 0)
        self.assertGreater(entry["file_metrics_count"], 0)
        self.assertGreater(len(entry["file_metrics"]), 0)

        result = subprocess.run(
            [sys.executable, str(PREFETCH_PY), "--json", "-f", str(PUBLIC_WIN7_PF)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(len(payload["Run Times"]), 1)
        self.assertEqual(payload["Version"], "Windows Vista/Windows 7")
        self.assertEqual(payload["Prefetch Hash"], "4A81B364")
        self.assertEqual(payload["Run Count"], "2")
        self.assertGreater(payload["Loaded DLLs"]["Count"], 0)
        self.assertGreater(payload["Files Referenced"]["Count"], 0)


class PrefetchUploaderTests(SimpleTestCase):
    def test_prepare_actions_sets_index_case_and_timestamp(self):
        jsonl = (SYNTH / "good_line.jsonl").read_text(encoding="utf-8")
        actions = PrefetchParser().prepare_actions(jsonl, "Acme", "WS-01")
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_index"], "prefetch")
        source = actions[0]["_source"]
        self.assertEqual(source["type"], "prefetch")
        self.assertEqual(source["case_name"], "Acme")
        self.assertEqual(source["system_name"], "WS-01")
        self.assertEqual(source["device"]["name"], "WS-01")
        self.assertTrue(source["@timestamp"])
        self.assertEqual(
            actions[0]["_id"],
            "Acme|WS-01|NOTEPAD.EXE|ABCD1234|1704192686000",
        )

    @patch.object(PrefetchParser, "process_to_elasticsearch")
    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_parse_scratch_path_uses_output_dir_for_case_system(self, mock_popen, mock_es):
        mock_es.return_value = (True, {"total_records": 1, "failed_records": 0})
        stdout = (SYNTH / "good_line.jsonl").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen(stdout, returncode=0)
        parser = PrefetchParser()
        input_file = Path(
            "/tmp/fe-ingest/finalize-1/raw/WS-01/Content/C/Windows/Prefetch/"
            "NOTEPAD.EXE-ABCD1234.pf"
        )
        output_dir = Path(settings.MEDIA_ROOT) / "Acme" / "WS-01"
        result = parser.parse(input_file, output_dir)
        self.assertTrue(result.success)
        self.assertEqual(mock_es.call_args.args[1], "Acme")
        self.assertEqual(mock_es.call_args.args[2], "WS-01")
        cmd = mock_popen.call_args.args[0]
        self.assertNotIn("-o", cmd)
        self.assertIn("--ocsf", cmd)


class PrefetchStreamingTests(SimpleTestCase):
    """Streaming stdout collection (mocked subprocess, synthetic fixtures)."""

    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_collect_good_lines(self, mock_popen):
        stdout = (SYNTH / "good_line.jsonl").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen(stdout, returncode=0)
        buffered = collect_prefetch_stdout(["prefetch.py", "--ocsf", "-f", "x.pf"])
        lines = [ln for ln in buffered.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["process"]["name"], "NOTEPAD.EXE")

    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_collect_skips_junk_stdout_line(self, mock_popen):
        stdout = (SYNTH / "mixed_stdout.jsonl").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen(stdout, returncode=0)
        with self.assertLogs("processor.parsers.prefetch.prefetch2es", level="WARNING") as logs:
            buffered = collect_prefetch_stdout(["prefetch.py", "--ocsf", "-f", "x.pf"])
        lines = [ln for ln in buffered.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["process"]["name"], "NOTEPAD.EXE")
        self.assertTrue(any("non-JSON" in msg for msg in logs.output))

    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_collect_nonzero_exit_indexes_nothing(self, mock_popen):
        stdout = (SYNTH / "good_line.jsonl").read_text(encoding="utf-8")
        stderr = (SYNTH / "nonzero_stderr.txt").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen(stdout, returncode=1, stderr_text=stderr)
        with self.assertRaises(subprocess.CalledProcessError) as ctx:
            collect_prefetch_stdout(["prefetch.py", "--ocsf", "-f", "x.pf"])
        self.assertIn("No valid prefetch files were found!", ctx.exception.stderr)

    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_collect_large_stderr_does_not_deadlock(self, mock_popen):
        stderr = (SYNTH / "large_stderr.txt").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen("", returncode=2, stderr_text=stderr)
        with self.assertRaises(subprocess.CalledProcessError) as ctx:
            collect_prefetch_stdout(["prefetch.py", "--ocsf", "-f", "x.pf"])
        self.assertIn("prefetch native crash detail", ctx.exception.stderr)
        self.assertGreater(len(ctx.exception.stderr), 100_000)

    @patch.object(PrefetchParser, "process_to_elasticsearch")
    @patch("processor.parsers.prefetch.prefetch2es.subprocess.Popen")
    def test_parse_nonzero_exit_keeps_error_shape(self, mock_popen, mock_es):
        stderr = (SYNTH / "nonzero_stderr.txt").read_text(encoding="utf-8")
        mock_popen.side_effect = _fake_popen("", returncode=1, stderr_text=stderr)
        parser = PrefetchParser()
        with self.assertRaises(Exception) as ctx:
            parser.parse(Path("/tmp/NOTEPAD.EXE-ABCD1234.pf"), Path("/tmp/out"))
        message = str(ctx.exception)
        self.assertTrue(message.startswith("Prefetch parser failed:"))
        self.assertEqual(message.count("Prefetch parser failed:"), 1)
        self.assertIn("No valid prefetch files were found!", message)
        mock_es.assert_not_called()


def _dt(year, month, day, hour, minute, second):
    return datetime(year, month, day, hour, minute, second)


def _format_run(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _mock_scca(
    *,
    format_version,
    run_times,
    raise_at=None,
    volumes=None,
    executable="NOTEPAD.EXE",
    prefetch_hash=0xABCD1234,
    run_count=1,
):
    """Build a MagicMock scca file for last-run / volume unit tests."""
    scca = MagicMock()
    scca.format_version = format_version
    scca.executable_filename = executable
    scca.prefetch_hash = prefetch_hash
    scca.run_count = run_count
    scca.number_of_filenames = 0
    scca.number_of_file_metrics_entries = 0
    scca.total_block_count = "N/A"
    scca.number_of_volumes = len(volumes or [])
    scca.uncompressed_size = "N/A"
    scca.compressed_size = "N/A"

    raise_slots = set(raise_at or [])

    def as_integer(index):
        if index in raise_slots:
            raise OSError(f"invalid last run time index {index}")
        if index >= len(run_times) or run_times[index] is None:
            return 0
        return 1

    def as_datetime(index):
        if index in raise_slots:
            raise OSError(f"invalid last run time index {index}")
        return run_times[index]

    scca.get_last_run_time_as_integer.side_effect = as_integer
    scca.get_last_run_time.side_effect = as_datetime

    vol_list = volumes or []

    def get_volume(i):
        return vol_list[i]

    scca.get_volume_information.side_effect = get_volume
    return scca


class PrefetchLastRunSlotTests(SimpleTestCase):
    """AC3–AC6: format-aware last-run slots and volume creation_time guards."""

    def setUp(self):
        prefetch_mod.output.clear()

    def tearDown(self):
        prefetch_mod.output.clear()

    @patch("processor.parsers.prefetch.prefetch.os.stat")
    @patch("processor.parsers.prefetch.prefetch.pyscca.open")
    def test_format30_slot3_error_keeps_record_and_warns(self, mock_open, mock_stat):
        """AC3: in-range slot error -> N/A + warning; other slots kept; 7 OCSF lines."""
        times = [_dt(2024, 1, i + 1, 10, 0, 0) for i in range(8)]
        scca = _mock_scca(format_version=30, run_times=times, raise_at={3})
        mock_open.return_value = scca
        mock_stat.return_value = MagicMock(st_size=100, st_ctime=0, st_mtime=0, st_atime=0)

        stderr = io.StringIO()
        with patch("processor.parsers.prefetch.prefetch.sys.stderr", stderr):
            parsed = parse_file("/tmp/NOTEPAD.EXE-ABCD1234.pf", False)

        self.assertIsNotNone(parsed)
        entry = parsed["NOTEPAD.EXE"]
        self.assertEqual(len(entry["last_run_times"]), 8)
        self.assertEqual(entry["last_run_times"][3], "N/A")
        for i in range(8):
            if i == 3:
                continue
            self.assertEqual(entry["last_run_times"][i], _format_run(times[i]))
        self.assertIn("slot 3", stderr.getvalue())
        self.assertIn("NOTEPAD.EXE-ABCD1234.pf", stderr.getvalue())

        with patch("processor.parsers.prefetch.prefetch.sys.stdout", io.StringIO()):
            written = output_ocsf(parsed)
        self.assertEqual(written, 7)

    @patch("processor.parsers.prefetch.prefetch.os.stat")
    @patch("processor.parsers.prefetch.prefetch.pyscca.open")
    def test_format30_eight_valid_times_yield_eight_ocsf(self, mock_open, mock_stat):
        """AC4: format-30 with 8 valid times still emits 8 OCSF records."""
        times = [_dt(2024, 2, i + 1, 12, 0, 0) for i in range(8)]
        scca = _mock_scca(format_version=30, run_times=times)
        mock_open.return_value = scca
        mock_stat.return_value = MagicMock(st_size=100, st_ctime=0, st_mtime=0, st_atime=0)

        parsed = parse_file("/tmp/NOTEPAD.EXE-ABCD1234.pf", False)
        self.assertIsNotNone(parsed)
        entry = parsed["NOTEPAD.EXE"]
        self.assertEqual(len(entry["last_run_times"]), 8)
        self.assertNotIn("N/A", entry["last_run_times"])
        with patch("processor.parsers.prefetch.prefetch.sys.stdout", io.StringIO()):
            self.assertEqual(output_ocsf(parsed), 8)

    @patch("processor.parsers.prefetch.prefetch.os.stat")
    @patch("processor.parsers.prefetch.prefetch.pyscca.open")
    def test_unknown_format_stops_after_later_slot_error(self, mock_open, mock_stat):
        """AC5: unknown format; error on slot 2 ends the loop with 2 entries."""
        times = [_dt(2024, 3, 1, 8, 0, 0), _dt(2024, 3, 2, 8, 0, 0)] + [None] * 6
        scca = _mock_scca(format_version=99, run_times=times, raise_at={2})
        mock_open.return_value = scca
        mock_stat.return_value = MagicMock(st_size=100, st_ctime=0, st_mtime=0, st_atime=0)

        parsed = parse_file("/tmp/NOTEPAD.EXE-ABCD1234.pf", False)
        self.assertIsNotNone(parsed)
        entry = parsed["NOTEPAD.EXE"]
        self.assertEqual(len(entry["last_run_times"]), 2)
        self.assertEqual(entry["last_run_times"][0], "2024-03-01 08:00:00")
        self.assertEqual(entry["last_run_times"][1], "2024-03-02 08:00:00")

    @patch("processor.parsers.prefetch.prefetch.os.stat")
    @patch("processor.parsers.prefetch.prefetch.pyscca.open")
    def test_volume_creation_time_error_keeps_null(self, mock_open, mock_stat):
        """AC6: --volumes keeps the record when volume creation_time raises."""
        times = [_dt(2024, 4, 1, 9, 0, 0)] + [None] * 7
        bad_creation = MagicMock()
        bad_creation.strftime.side_effect = OSError("bad creation time")
        volume = MagicMock()
        volume.device_path = "\\VOLUME{contoso}"
        volume.creation_time = bad_creation
        volume.serial_number = 0x1234
        volume.file_references = []
        volume.directories = []

        scca = _mock_scca(format_version=30, run_times=times, volumes=[volume])
        mock_open.return_value = scca
        mock_stat.return_value = MagicMock(st_size=100, st_ctime=0, st_mtime=0, st_atime=0)

        parsed = parse_file("/tmp/NOTEPAD.EXE-ABCD1234.pf", True)
        self.assertIsNotNone(parsed)
        entry = parsed["NOTEPAD.EXE"]
        self.assertIn("volumes", entry)
        self.assertEqual(entry["volumes"][0]["creation_time"], None)
        self.assertEqual(entry["volumes"][0]["device_path"], "\\VOLUME{contoso}")
