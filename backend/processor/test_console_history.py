"""Tests for PowerShell ConsoleHost_history.txt timestamp handling."""

import json
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.parsers.PowerShell.ConsoleHistory.console_history import (
    UNKNOWN_TIME_MS,
    UNKNOWN_TIMESTAMP_ISO,
    ConsoleHistoryParser,
    _apply_timestamp_to_doc,
    _normalize_path_for_match,
    _path_suffix_for_mft_lookup,
    enrich_console_history_timestamps,
    lookup_mft_last_modified_ms,
    record_to_ocsf,
)


class ConsoleHistoryTimestampTests(TestCase):
    def test_apply_timestamp_known_time(self):
        time_ms = 1672531200000  # 2023-01-01T00:00:00Z
        doc = {"time": time_ms, "unmapped": {}}
        _apply_timestamp_to_doc(doc)
        self.assertEqual(doc["@timestamp"], "2023-01-01T00:00:00+00:00")
        self.assertNotIn("execution_time_unknown", doc["unmapped"])

    def test_apply_timestamp_unknown_time_uses_sentinel(self):
        doc = {"time": 0, "unmapped": {}}
        _apply_timestamp_to_doc(doc)
        self.assertEqual(doc["@timestamp"], UNKNOWN_TIMESTAMP_ISO)
        self.assertTrue(doc["unmapped"]["execution_time_unknown"])

    def test_prepare_actions_never_uses_current_year_for_unknown(self):
        parser = ConsoleHistoryParser()
        with tempfile.NamedTemporaryFile(mode="w+", suffix=".jsonl", delete=False) as tmp:
            record = record_to_ocsf(
                command_line="Get-Process",
                time_ms=UNKNOWN_TIME_MS,
                username="alice",
                source_file="Acme/WS-01/Users/alice/AppData/ConsoleHost_history.txt",
                file_name="ConsoleHost_history.txt",
                file_extension="txt",
                command_index=1,
                is_last_command=False,
            )
            tmp.write(json.dumps(record) + "\n")
            tmp.flush()
            actions = parser.prepare_actions(tmp.name, "Acme", "WS-01")

        self.assertEqual(len(actions), 1)
        source = actions[0]["_source"]
        self.assertEqual(source["@timestamp"], UNKNOWN_TIMESTAMP_ISO)
        self.assertTrue(source["unmapped"]["execution_time_unknown"])
        self.assertNotIn("2026", source["@timestamp"])

    def test_prepare_actions_sets_real_timestamp_for_last_command(self):
        parser = ConsoleHistoryParser()
        time_ms = 1672531200000  # 2023-01-01T00:00:00Z
        with tempfile.NamedTemporaryFile(mode="w+", suffix=".jsonl", delete=False) as tmp:
            record = record_to_ocsf(
                command_line="Get-Service",
                time_ms=time_ms,
                username="alice",
                source_file="Acme/WS-01/Users/alice/AppData/ConsoleHost_history.txt",
                file_name="ConsoleHost_history.txt",
                file_extension="txt",
                command_index=2,
                is_last_command=True,
            )
            tmp.write(json.dumps(record) + "\n")
            tmp.flush()
            actions = parser.prepare_actions(tmp.name, "Acme", "WS-01")

        source = actions[0]["_source"]
        self.assertEqual(source["@timestamp"], "2023-01-01T00:00:00+00:00")
        self.assertNotIn("execution_time_unknown", source.get("unmapped", {}))

    def test_record_to_ocsf_marks_metadata(self):
        older = record_to_ocsf(
            command_line="cd C:\\",
            time_ms=0,
            username="bob",
            source_file="Acme/HOST-A/Users/bob/AppData/ConsoleHost_history.txt",
            file_name="ConsoleHost_history.txt",
            file_extension="txt",
            command_index=1,
            is_last_command=False,
        )
        last = record_to_ocsf(
            command_line="Get-ChildItem",
            time_ms=1673788800000,
            username="bob",
            source_file="Acme/HOST-A/Users/bob/AppData/ConsoleHost_history.txt",
            file_name="ConsoleHost_history.txt",
            file_extension="txt",
            command_index=2,
            is_last_command=True,
        )
        self.assertEqual(older["unmapped"]["command_index"], 1)
        self.assertFalse(older["unmapped"]["is_last_command"])
        self.assertTrue(older["unmapped"]["execution_time_unknown"])
        self.assertEqual(last["unmapped"]["command_index"], 2)
        self.assertTrue(last["unmapped"]["is_last_command"])
        self.assertNotIn("execution_time_unknown", last["unmapped"])

    def test_path_suffix_for_mft_lookup(self):
        relative = "Acme/WS-01/Users/alice/AppData/ConsoleHost_history.txt"
        suffix = _path_suffix_for_mft_lookup(relative)
        self.assertEqual(suffix, "users/alice/appdata/consolehost_history.txt")

    def test_normalize_path_for_match(self):
        self.assertEqual(
            _normalize_path_for_match("C:\\Users\\alice\\ConsoleHost_history.txt"),
            "c:/users/alice/consolehost_history.txt",
        )

    def test_lookup_mft_last_modified_ms_from_es(self):
        es = MagicMock()
        es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_source": {
                            "time": 1673788800000,
                            "file": {"modified_time": 1673788800000},
                        }
                    }
                ]
            }
        }
        result = lookup_mft_last_modified_ms(
            es,
            "Acme",
            "WS-01",
            "Acme/WS-01/Users/alice/AppData/ConsoleHost_history.txt",
        )
        self.assertEqual(result, 1673788800000)
        es.search.assert_called_once()

    def test_enrich_console_history_timestamps_updates_docs(self):
        es = MagicMock()
        es.search.side_effect = [
            {
                "hits": {
                    "hits": [
                        {
                            "_id": "doc-1",
                            "_source": {
                                "time": 0,
                                "unmapped": {
                                    "source_file": "Acme/WS-01/Users/alice/AppData/ConsoleHost_history.txt",
                                },
                            },
                        }
                    ]
                }
            },
        ]

        with patch(
            "processor.parsers.PowerShell.ConsoleHistory.console_history.lookup_mft_last_modified_ms",
            return_value=1673788800000,
        ):
            with patch(
                "processor.parsers.PowerShell.ConsoleHistory.console_history.helpers.bulk",
                return_value=(1, 0),
            ) as mock_bulk:
                updated = enrich_console_history_timestamps(es, "Acme", "WS-01")

        self.assertEqual(updated, 1)
        mock_bulk.assert_called_once()
        action = mock_bulk.call_args[0][1][0]
        self.assertEqual(action["_op_type"], "update")
        self.assertEqual(action["doc"]["time"], 1673788800000)

    @patch.object(ConsoleHistoryParser, "process_to_elasticsearch", return_value=(True, {}))
    def test_parse_assigns_last_command_mft_time(self, mock_es_upload):
        parser = ConsoleHistoryParser()
        parser.es = MagicMock()

        with tempfile.TemporaryDirectory() as media_root:
            history_dir = (
                Path(media_root) / "media" / "Acme" / "WS-01" / "Users" / "alice" / "AppData"
            )
            history_dir.mkdir(parents=True)
            history_file = history_dir / "ConsoleHost_history.txt"
            history_file.write_text("Get-Process\nGet-Service\n", encoding="utf-8")

            with patch(
                "processor.parsers.PowerShell.ConsoleHistory.console_history.lookup_mft_last_modified_ms",
                return_value=1673788800000,
            ):
                result = parser.parse(history_file, history_dir)

        self.assertTrue(result.success)
        mock_es_upload.assert_called_once()
        jsonl_path = mock_es_upload.call_args[0][0]
        lines = Path(jsonl_path).read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 2)
        first = json.loads(lines[0])
        last = json.loads(lines[1])
        self.assertEqual(first["time"], UNKNOWN_TIME_MS)
        self.assertTrue(first["unmapped"]["execution_time_unknown"])
        self.assertFalse(first["unmapped"]["is_last_command"])
        self.assertEqual(last["time"], 1673788800000)
        self.assertTrue(last["unmapped"]["is_last_command"])
        self.assertNotIn("execution_time_unknown", last["unmapped"])
