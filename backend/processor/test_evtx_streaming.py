"""EVTX Parse streams events into Elasticsearch without materializing all actions."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.models import Organization, ProcessedFile, System
from processor.parsers.base_parser import ParserResult
from processor.parsers.evtx.evtx import EVTXParser
from processor.parsers.evtx.evtx_ocsf import compute_evtx_document_id, evtx_to_ocsf
from processor.tasks import process_parser_task


def _raw_security_4624(*, record_id: int, computer: str = "WS-01") -> dict:
    return {
        "Event": {
            "System": {
                "Channel": "Security",
                "Computer": computer,
                "EventID": 4624,
                "EventRecordID": record_id,
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "TargetUserName": "alice",
                "TargetDomainName": "CONTOSO",
                "LogonType": 3,
                "IpAddress": "192.0.2.10",
            },
        }
    }


def _jsonl(*raw_events: dict) -> str:
    return "\n".join(json.dumps(event) for event in raw_events) + "\n"


class EvtxStreamingTests(TestCase):
    def test_process_to_elasticsearch_indexes_via_generator_not_full_list(self):
        raw_a = _raw_security_4624(record_id=1001)
        raw_b = _raw_security_4624(record_id=1002)
        parser = EVTXParser()
        seen_actions = []
        received_is_list = None
        progress_ticks: list[int] = []

        def fake_streaming_bulk(_es, actions, **_kwargs):
            nonlocal received_is_list
            received_is_list = isinstance(actions, list)
            for action in actions:
                seen_actions.append(action)
                yield True, {"index": {"_id": action.get("_id")}}

        with (
            patch.object(parser, "ensure_evtx_v2_index_and_alias"),
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.evtx.evtx.helpers.streaming_bulk",
                fake_streaming_bulk,
            ),
        ):
            ok, stats = parser.process_to_elasticsearch(
                _jsonl(raw_a, raw_b),
                "contoso",
                "WS-01",
                from_string=True,
                progress=progress_ticks.append,
            )

        self.assertTrue(ok)
        self.assertFalse(received_is_list)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats["failed_records"], 0)
        self.assertEqual(len(seen_actions), 2)
        self.assertTrue(all(a["_index"] == "evtx" for a in seen_actions))
        self.assertTrue(all(a["_source"].get("search_blob") for a in seen_actions))
        self.assertEqual(progress_ticks[-1], 2)

        expected_a = compute_evtx_document_id(evtx_to_ocsf(raw_a), "contoso", "WS-01", raw_a)
        expected_b = compute_evtx_document_id(evtx_to_ocsf(raw_b), "contoso", "WS-01", raw_b)
        self.assertEqual(seen_actions[0]["_id"], expected_a)
        self.assertEqual(seen_actions[1]["_id"], expected_b)
        self.assertNotEqual(expected_a, expected_b)


class EvtxParseProgressTaskTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="contoso", folder_path="contoso")
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
            status="Parsing Files",
        )
        self.processed_file = ProcessedFile.objects.create(
            system=self.system,
            file_name="Application.evtx",
            file_path="/data/contoso/WS-01/raw/Application.evtx",
            file_type="evtx",
            parser_name="evtx",
            status="PENDING",
            parse_generation=1,
        )

    @patch("processor.identity_artifacts.sync_case_users_from_es", return_value=0)
    @patch("processor.tasks.enrich_console_history_timestamps_task.delay")
    @patch("processor.tasks.importlib.import_module")
    def test_process_parser_task_passes_progress_into_evtx_parse(
        self, mock_import, _mock_enrich, _mock_sync
    ):
        captured: dict = {}
        processed_file_id = self.processed_file.id

        class FakeEVTXParser:
            def parse(self, input_file, output_dir, progress=None):
                captured["progress"] = progress
                if progress:
                    progress(12)
                    captured["records_during_parse"] = ProcessedFile.objects.get(
                        pk=processed_file_id
                    ).records_processed
                return ParserResult(
                    success=True,
                    parsed_data={"total_records": 12, "failed_records": 0},
                )

        fake_module = MagicMock()
        fake_module.EVTXParser = FakeEVTXParser
        mock_import.return_value = fake_module
        orig_run = process_parser_task._orig_run

        def _sync_noop(fn):
            def _inner(*_args, **_kwargs):
                return None

            return _inner

        with patch.dict(
            orig_run.__globals__,
            {
                "get_channel_layer": MagicMock(return_value=MagicMock()),
                "async_to_sync": _sync_noop,
            },
        ):
            process_parser_task.run(
                self.processed_file.file_path,
                "evtx",
                "",
                self.system.id,
                {
                    "processed_file_id": self.processed_file.id,
                    "parse_generation": 1,
                },
            )

        self.assertTrue(callable(captured.get("progress")))
        self.assertEqual(captured.get("records_during_parse"), 12)
        self.processed_file.refresh_from_db()
        self.assertEqual(self.processed_file.status, "COMPLETED")
        self.assertEqual(self.processed_file.records_processed, 12)
