"""Reassembled 4104 docs must keep forensic event time, not ingest/now."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from django.test import SimpleTestCase

from processor.parsers.detection import reassembly_4104 as mod
from processor.parsers.detection.reassembly_4104 import (
    _apply_forensic_timestamp,
    reassemble_4104_fragments,
)


class Reassembly4104TimestampTests(SimpleTestCase):
    def test_apply_forensic_timestamp_from_time_ms(self):
        derived: dict = {"metadata": {}, "unmapped": {}}
        # 2023-01-15T23:28:25.288Z
        _apply_forensic_timestamp(derived, 1673825305288)
        self.assertEqual(derived["time"], 1673825305288)
        self.assertTrue(derived["@timestamp"].startswith("2023-01-15T23:28:25"))
        self.assertNotIn("2026-", derived["@timestamp"])

    def test_reassemble_preserves_2023_timestamp_via_bulk(self):
        event_ms = 1673825305288
        frag_source = {
            "time": event_ms,
            "@timestamp": "2023-01-15T23:28:25.288000+00:00",
            "case_name": "contoso",
            "system_name": "WS-01",
            "type": "evtx",
            "metadata": {
                "event_code": "4104",
                "original_time": "2023-01-15T23:28:25.288131Z",
            },
            "script": {
                "uid": "sb-uid-2",
                "script_content": "function Invoke-Demo {}",
            },
            "unmapped": {
                "message_number": 1,
                "message_total": 1,
                "script_block_id": "sb-uid-2",
                "evtx_system": {"system_time": "2023-01-15T23:28:25.288131Z"},
                "evtx_event_data": {
                    "MessageNumber": 1,
                    "MessageTotal": 1,
                    "ScriptBlockText": "function Invoke-Demo {}",
                },
            },
        }
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": [{"_id": "frag-a", "_source": frag_source}]}}
        captured: list = []

        def _bulk(_es, actions, raise_on_error=False):
            captured.extend(list(actions))
            return (len(captured), [])

        original = mod.helpers.bulk
        mod.helpers.bulk = _bulk
        try:
            n = reassemble_4104_fragments(es, case_name="contoso", system_name="WS-01")
        finally:
            mod.helpers.bulk = original

        self.assertEqual(n, 1)
        self.assertEqual(len(captured), 1)
        src = captured[0]["_source"]
        self.assertEqual(src["time"], event_ms)
        ts = datetime.fromisoformat(str(src["@timestamp"]).replace("Z", "+00:00"))
        self.assertEqual(ts.year, 2023)
        self.assertNotEqual(ts.date(), datetime.now(timezone.utc).date())
