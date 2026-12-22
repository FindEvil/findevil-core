"""Unit tests for EVTXParser ocsf-bulk wiring (#364 Step 2)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

from django.test import SimpleTestCase

from processor.parsers.evtx.evtx import (
    EVTX_INTERCHANGE_JSONL,
    EVTX_INTERCHANGE_OCSF_BULK,
    clear_evtx_ocsf_bulk_probe_cache,
    fe_evtx_supports_ocsf_bulk,
    select_evtx_interchange,
)


class EvtxOcsfBulkWireTests(SimpleTestCase):
    def setUp(self):
        clear_evtx_ocsf_bulk_probe_cache()

    def tearDown(self):
        clear_evtx_ocsf_bulk_probe_cache()

    def test_probe_true_when_help_lists_ocsf_bulk(self):
        dump = Path("/tmp/fe-evtx-test")
        help_text = "Usage: fe-evtx [-o jsonl|json|ocsf-bulk] FILE\n"
        with mock.patch("processor.parsers.evtx.evtx.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=help_text, stderr="", returncode=0)
            self.assertTrue(fe_evtx_supports_ocsf_bulk(dump))

    def test_select_interchange_default_jsonl_without_opt_in(self):
        dump = Path("/tmp/fe-evtx-test")
        help_text = "ocsf-bulk\n"
        with mock.patch("processor.parsers.evtx.evtx.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=help_text, stderr="", returncode=0)
            with mock.patch.dict(
                "os.environ",
                {"FE_EVTX_USE_OCSF_BULK": "", "FE_EVTX_INTERCHANGE": ""},
                clear=False,
            ):
                self.assertEqual(select_evtx_interchange(dump), EVTX_INTERCHANGE_JSONL)

    def test_select_interchange_ocsf_bulk_when_opt_in_and_probe_ok(self):
        dump = Path("/tmp/fe-evtx-test")
        help_text = "ocsf-bulk\n"
        with mock.patch("processor.parsers.evtx.evtx.subprocess.run") as run:
            run.return_value = mock.Mock(stdout=help_text, stderr="", returncode=0)
            with mock.patch.dict(
                "os.environ",
                {"FE_EVTX_USE_OCSF_BULK": "1", "FE_EVTX_INTERCHANGE": ""},
                clear=False,
            ):
                self.assertEqual(select_evtx_interchange(dump), EVTX_INTERCHANGE_OCSF_BULK)

    def test_kill_switch_forces_jsonl(self):
        dump = Path("/tmp/fe-evtx-test")
        with mock.patch.dict(
            "os.environ",
            {"FE_EVTX_USE_OCSF_BULK": "1", "FE_EVTX_INTERCHANGE": "jsonl"},
            clear=False,
        ):
            self.assertEqual(select_evtx_interchange(dump), EVTX_INTERCHANGE_JSONL)

    def test_ocsf_bulk_extracts_system_6011_hostname_entries(self):
        import json

        from processor.parsers.evtx.evtx import EVTXParser

        parser = EVTXParser.__new__(EVTXParser)
        parser.INDEX_NAME = "evtx"
        raw_event = {
            "Event": {
                "System": {
                    "Channel": "System",
                    "Computer": "NEW-HOST.contoso.local",
                    "EventID": 6011,
                    "EventRecordID": 42,
                    "TimeCreated_attributes": {"SystemTime": "2024-01-02T03:04:05.000000Z"},
                },
                "EventData": {"Data": ["OLD-HOST", "NEW-HOST"]},
            }
        }
        source = {
            "time": 1704164645000,
            "unmapped": {
                "channel": "System",
                "event_id": 6011,
                "evtx_event_data": {"Data": ["OLD-HOST", "NEW-HOST"]},
            },
            "evtx_raw": raw_event,
        }
        line = json.dumps("doc-6011") + "\t" + json.dumps(source) + "\n"
        bulk_entries = []
        actions = list(parser._iter_actions_from_ocsf_bulk(line, bulk_entries))
        self.assertEqual(len(actions), 1)

        jsonl_entries = []
        list(
            parser._iter_actions_from_jsonl(
                json.dumps(raw_event) + "\n", "contoso", "WS-01", jsonl_entries
            )
        )
        self.assertEqual(bulk_entries, jsonl_entries)
        self.assertEqual(len(bulk_entries), 1)
        self.assertEqual(bulk_entries[0]["old_name"], "OLD-HOST")
        self.assertEqual(bulk_entries[0]["new_name"], "NEW-HOST")

    def test_raw_ndjson_passthrough_skips_source_json_loads_and_captures_6011(self):
        import json

        from processor.parsers.evtx.evtx import EVTXParser

        parser = EVTXParser.__new__(EVTXParser)
        parser.INDEX_NAME = "evtx"
        parser.INDEX_PHYSICAL = "evtx-v2"
        parser.es = mock.Mock()
        parser.es.bulk.return_value = {"errors": False, "items": []}
        parser.ensure_evtx_v2_index_and_alias = mock.Mock()
        parser.create_aliases = mock.Mock()

        normal_src = json.dumps({"unmapped": {"channel": "Security", "event_id": 4624}})
        ev_6011_raw = {
            "Event": {
                "System": {
                    "Channel": "System",
                    "Computer": "NEW-HOST.contoso.local",
                    "EventID": 6011,
                    "EventRecordID": 42,
                    "TimeCreated_attributes": {"SystemTime": "2024-01-02T03:04:05.000000Z"},
                },
                "EventData": {"Data": ["OLD-HOST", "NEW-HOST"]},
            }
        }
        src_6011 = json.dumps(
            {
                "time": 1704164645000,
                "unmapped": {
                    "channel": "System",
                    "event_id": 6011,
                    "evtx_event_data": {"Data": ["OLD-HOST", "NEW-HOST"]},
                },
                "evtx_raw": ev_6011_raw,
            }
        )
        stream = (
            json.dumps("id-normal")
            + "\t"
            + normal_src
            + "\n"
            + json.dumps("id-6011")
            + "\t"
            + src_6011
            + "\n"
        )
        real_loads = json.loads
        loaded_args = []

        def spy_loads(s, *args, **kwargs):
            loaded_args.append(s)
            return real_loads(s, *args, **kwargs)

        with mock.patch("processor.parsers.evtx.evtx.json.loads", side_effect=spy_loads):
            ok, stats = parser.process_ocsf_bulk_stream_to_elasticsearch(stream, "contoso", "WS-01")
        self.assertTrue(ok)
        self.assertEqual(stats["total_records"], 2)
        self.assertEqual(stats["failed_records"], 0)
        self.assertEqual(stats["bulk_transport"], "raw_ndjson")
        self.assertNotIn(normal_src, loaded_args)
        self.assertEqual(len(stats["hostname_6011_entries"]), 1)
        self.assertEqual(stats["hostname_6011_entries"][0]["old_name"], "OLD-HOST")
        self.assertEqual(stats["hostname_6011_entries"][0]["new_name"], "NEW-HOST")
        bulk_body = parser.es.bulk.call_args.kwargs["body"]
        self.assertEqual(len(bulk_body), 4)
        self.assertEqual(bulk_body[1], normal_src)
        self.assertEqual(bulk_body[3], src_6011)

    def test_evtx_recovered_mapping_and_python_marker(self):
        from processor.parsers.evtx.evtx import _evtx_unmapped_mapping
        from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf

        self.assertEqual(
            _evtx_unmapped_mapping()["properties"]["evtx_recovered"], {"type": "boolean"}
        )
        doc = evtx_to_ocsf(
            {
                "Event": {
                    "System": {
                        "Channel": "Custom/Test",
                        "Computer": "WS-01",
                        "EventID": 9999,
                        "EventRecordID": 7,
                        "TimeCreated_attributes": {"SystemTime": "2024-01-02T03:04:05.000000Z"},
                    },
                    "EventData": {"Foo": "bar"},
                },
                "_fe_recovered": True,
            }
        )
        self.assertTrue(doc["unmapped"]["evtx_recovered"])
        self.assertNotIn("_fe_recovered", doc["evtx_raw"])
