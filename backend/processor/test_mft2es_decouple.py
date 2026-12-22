"""Tests that standard MFT parse does not extract resident streams."""

import csv
import io
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.parsers.mft.mft2es import (
    MFTParser,
    build_fe_mft_resident_extract_cmd,
    clear_ocsf_bulk_probe_cache,
)

PARENT_TS = {
    "StandardInfoCreated": "2024-01-02T10:00:00Z",
    "StandardInfoLastModified": "2024-01-02T10:51:26Z",
    "StandardInfoLastAccess": "2024-01-02T10:51:26Z",
    "FileNameCreated": "2024-01-02T10:00:00Z",
    "FileNameLastModified": "2024-01-02T10:51:26Z",
    "FileNameLastAccess": "2024-01-02T10:51:26Z",
}

_CSV_FIELDS = [
    "EntryId",
    "Sequence",
    "FullPath",
    "FileSize",
    "IsADirectory",
    "IsDeleted",
    "IsAds",
    "StreamName",
    "StreamResident",
    "ZoneId",
    "HostUrl",
    "ReferrerUrl",
    "HasAlternateDataStreams",
    "AdsNames",
    *PARENT_TS.keys(),
]


def _csv_with_rows(*paths: tuple[str, str]) -> io.StringIO:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_CSV_FIELDS)
    writer.writeheader()
    for entry_id, path in paths:
        writer.writerow(
            {
                "EntryId": entry_id,
                "Sequence": "1",
                "FullPath": path,
                "FileSize": "4096",
                "IsADirectory": "false",
                "IsDeleted": "false",
                "IsAds": "false",
                "StreamName": "",
                "StreamResident": "",
                "ZoneId": "",
                "HostUrl": "",
                "ReferrerUrl": "",
                "HasAlternateDataStreams": "false",
                "AdsNames": "",
                **PARENT_TS,
            }
        )
    buf.seek(0)
    return buf


class Mft2esDecoupleTests(TestCase):
    @patch("processor.parsers.mft.mft2es.subprocess.Popen")
    @patch("processor.parsers.mft.mft2es.MFTParser.process_csv_stream_to_elasticsearch")
    @patch(
        "processor.parsers.mft.mft2es.select_mft_interchange",
        return_value="csv",
    )
    @patch("processor.parsers.mft.mft2es._resolve_fe_mft_path")
    def test_standard_parse_omits_extract_resident_streams(
        self, mock_bin_path, _mock_select, mock_es, mock_popen
    ):
        with tempfile.NamedTemporaryFile(suffix="fe-mft", delete=False) as fe_bin:
            fe_bin.write(b"")
            bin_path = Path(fe_bin.name)
        mock_bin_path.return_value = bin_path
        mock_proc = MagicMock()
        mock_proc.stdout = io.StringIO("header\n")
        mock_proc.returncode = 0
        mock_proc.poll.return_value = 0
        mock_proc.wait.return_value = 0
        mock_popen.return_value = mock_proc
        mock_es.return_value = (True, {"total_records": 0, "failed_records": 0})

        try:
            with tempfile.NamedTemporaryFile(suffix="MFT") as mft:
                parser = MFTParser()
                parser.parse(Path(mft.name), Path(tempfile.gettempdir()))

            cmd = mock_popen.call_args[0][0]
            self.assertNotIn("--extract-resident-streams", cmd)
            self.assertIn("-o", cmd)
            self.assertIn("csv", cmd)
            mock_es.assert_called_once()
        finally:
            bin_path.unlink(missing_ok=True)


class Mft2esStreamingTests(TestCase):
    def test_csv_stream_indexes_via_generator_not_full_list(self):
        csv_buf = _csv_with_rows(
            ("100", r"\Windows\System32\cmd.exe"),
            ("101", r"\Users\alice\Downloads\drop.zip"),
        )
        parser = MFTParser()
        seen_actions = []
        received_is_list = None

        def fake_streaming_bulk(_es, actions, **_kwargs):
            nonlocal received_is_list
            received_is_list = isinstance(actions, list)
            for action in actions:
                seen_actions.append(action)
                yield True, {"index": {"_id": "ok"}}

        with (
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.mft.mft2es.helpers.streaming_bulk",
                fake_streaming_bulk,
            ),
        ):
            ok, stats = parser.process_csv_stream_to_elasticsearch(
                csv_buf, "acme", "WS-01", drive_letter="C:/"
            )

        self.assertTrue(ok)
        self.assertFalse(received_is_list)
        self.assertGreater(stats["total_records"], 0)
        self.assertEqual(stats["total_records"], len(seen_actions))
        self.assertEqual(stats["failed_records"], 0)
        self.assertTrue(all(a["_index"] == "mft" for a in seen_actions))
        self.assertTrue(all(a.get("_id") for a in seen_actions))
        self.assertTrue(all(a["_source"].get("search_blob") for a in seen_actions))


class ResidentExtractCmdTests(TestCase):
    def setUp(self):
        clear_ocsf_bulk_probe_cache()

    def tearDown(self):
        clear_ocsf_bulk_probe_cache()

    def test_uses_none_format_with_auto_sized_threads_when_supported(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft") as fe_bin:
            with (
                patch("processor.parsers.mft.mft2es.subprocess.run") as mock_run,
                patch("processor.fe_env.container_cpu_limit", return_value=12.0),
                patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("FE_PARSER_THREADS", None)
                os.environ.pop("FE_SMALL", None)
                mock_run.return_value = MagicMock(
                    stdout="Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk|none]\n",
                    stderr="",
                )
                cmd = build_fe_mft_resident_extract_cmd(Path(fe_bin.name), "/tmp/out", "/tmp/$MFT")
        self.assertEqual(
            cmd,
            [
                fe_bin.name,
                "--extract-resident-streams",
                "/tmp/out",
                "-o",
                "none",
                "--threads",
                "4",
                "/tmp/$MFT",
            ],
        )

    def test_uses_single_thread_on_small_host_for_resident_extract(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft") as fe_bin:
            with (
                patch("processor.parsers.mft.mft2es.subprocess.run") as mock_run,
                patch("processor.fe_env.container_cpu_limit", return_value=4.0),
                patch.dict(os.environ, {}, clear=False),
            ):
                os.environ.pop("FE_PARSER_THREADS", None)
                os.environ.pop("FE_SMALL", None)
                mock_run.return_value = MagicMock(
                    stdout="Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk|none]\n",
                    stderr="",
                )
                cmd = build_fe_mft_resident_extract_cmd(Path(fe_bin.name), "/tmp/out", "/tmp/$MFT")
        self.assertIn("--threads", cmd)
        self.assertEqual(cmd[cmd.index("--threads") + 1], "1")

    def test_respects_fe_parser_threads_on_none_format(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft") as fe_bin:
            with (
                patch("processor.parsers.mft.mft2es.subprocess.run") as mock_run,
                patch.dict(os.environ, {"FE_PARSER_THREADS": "8"}, clear=False),
            ):
                mock_run.return_value = MagicMock(
                    stdout="Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk|none]\n",
                    stderr="",
                )
                cmd = build_fe_mft_resident_extract_cmd(Path(fe_bin.name), "/tmp/out", "/tmp/$MFT")
        self.assertIn("--threads", cmd)
        self.assertEqual(cmd[cmd.index("--threads") + 1], "8")

    def test_falls_back_to_csv_for_old_binary_without_none(self):
        with tempfile.NamedTemporaryFile(suffix="fe-mft") as fe_bin:
            clear_ocsf_bulk_probe_cache()
            with patch("processor.parsers.mft.mft2es.subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(
                    stdout="Usage: fe-mft [-o csv|json|jsonl|ocsf-bulk]\n",
                    stderr="",
                )
                old_cmd = build_fe_mft_resident_extract_cmd(
                    Path(fe_bin.name), "/tmp/out", "/tmp/$MFT"
                )
            self.assertNotIn("none", old_cmd)
            self.assertIn("csv", old_cmd)

    def test_filevault_extract_discards_stdout(self):
        from processor.filevault_tasks import _run_fe_mft_extract

        with tempfile.NamedTemporaryFile(suffix="fe-mft") as fe_bin:
            with tempfile.TemporaryDirectory() as extract_dir:
                with (
                    patch(
                        "processor.filevault_tasks._resolve_fe_mft_path",
                        return_value=Path(fe_bin.name),
                    ),
                    patch(
                        "processor.filevault_tasks.build_fe_mft_resident_extract_cmd",
                        return_value=[fe_bin.name, "-o", "none", "/tmp/$MFT"],
                    ),
                    patch("processor.filevault_tasks.subprocess.run") as mock_run,
                ):
                    mock_run.return_value = MagicMock(returncode=0, stderr="")
                    _run_fe_mft_extract("/tmp/$MFT", extract_dir)
                kwargs = mock_run.call_args.kwargs
                self.assertEqual(kwargs.get("stdout"), subprocess.DEVNULL)
                self.assertEqual(kwargs.get("stderr"), subprocess.PIPE)
