"""Parsers stream JSONL into Elasticsearch instead of holding the whole file."""

from __future__ import annotations

import json
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.stream_index import BULK_CHUNK_SIZE, index_action_stream
from processor.parsers.usnjrnl.usn import USNParser


class StreamIndexTests(SimpleTestCase):
    def test_usn_indexes_a_file_without_building_an_action_list(self):
        lines = []
        for i in range(5):
            lines.append(
                json.dumps(
                    {
                        "time": 1700000000000 + i,
                        "file": {"name": f"note{i}.txt"},
                        "unmapped": {"reference_number": str(i)},
                    }
                )
            )
        payload = "\n".join(lines) + "\n"
        parser = USNParser()
        seen = []
        was_list = None

        def fake_streaming_bulk(_es, actions, **kwargs):
            nonlocal was_list
            was_list = isinstance(actions, list)
            self.assertLessEqual(kwargs["chunk_size"], BULK_CHUNK_SIZE)
            self.assertLessEqual(kwargs["max_chunk_bytes"], 8 * 1024 * 1024)
            for action in actions:
                seen.append(action)
                yield True, {}

        with (
            patch.object(parser, "create_index_if_not_exists"),
            patch.object(parser, "create_aliases"),
            patch(
                "processor.parsers.stream_index.helpers.streaming_bulk",
                fake_streaming_bulk,
            ),
        ):
            ok, stats = parser.process_to_elasticsearch(payload, "contoso", "WS-01")

        self.assertTrue(ok)
        self.assertFalse(was_list)
        self.assertEqual(stats["total_records"], 5)
        self.assertEqual(seen[0]["_source"]["reference_number"], "0")
        self.assertIn("search_blob", seen[0]["_source"])

    def test_index_action_stream_counts_failures(self):
        def fake_streaming_bulk(_es, actions, **_kwargs):
            for index, _action in enumerate(actions):
                yield index != 1, {"index": {"error": "boom"}}

        actions = [{"_index": "usnjrnl", "_source": {"n": i}} for i in range(3)]
        with patch(
            "processor.parsers.stream_index.helpers.streaming_bulk",
            fake_streaming_bulk,
        ):
            ok_count, fail_count = index_action_stream(object(), iter(actions))
        self.assertEqual(ok_count, 2)
        self.assertEqual(fail_count, 1)
