"""4104 reassembly pages fragments instead of one 5,000-document search."""

from __future__ import annotations

from unittest.mock import MagicMock

from django.test import SimpleTestCase

from processor.parsers.detection.reassembly_4104 import (
    FRAGMENT_PAGE_SIZE,
    FRAGMENT_SOURCE_FIELDS,
    search_4104_fragment_hits,
)


def _hit(doc_id: str, sort_time: int) -> dict:
    return {
        "_id": doc_id,
        "sort": [sort_time, doc_id],
        "_source": {
            "time": sort_time,
            "script": {"uid": "block-1", "script_content": "Write-Host"},
            "unmapped": {"message_number": 1, "message_total": 1, "script_block_id": "block-1"},
        },
    }


class Reassembly4104PagingTests(SimpleTestCase):
    def test_pages_with_search_after_and_narrow_source(self):
        es = MagicMock()
        es.open_point_in_time.return_value = {"id": "pit-1"}
        full_page = [_hit(f"id-{i}", 1700000000000 + i) for i in range(FRAGMENT_PAGE_SIZE)]
        es.search.side_effect = [
            {"pit_id": "pit-1", "hits": {"hits": full_page}},
            {"pit_id": "pit-2", "hits": {"hits": [_hit("id-tail", 1700000099999)]}},
        ]
        hits = search_4104_fragment_hits(es, case_name="contoso", system_name="WS-01")
        self.assertEqual(len(hits), FRAGMENT_PAGE_SIZE + 1)
        first_call = es.search.call_args_list[0]
        second_call = es.search.call_args_list[1]
        first = first_call.kwargs["body"]
        second = second_call.kwargs["body"]
        self.assertNotIn("index", first_call.kwargs)
        self.assertEqual(first["pit"], {"id": "pit-1", "keep_alive": "2m"})
        self.assertEqual(second["pit"], {"id": "pit-1", "keep_alive": "2m"})
        self.assertEqual(first["sort"], [{"time": "asc"}, {"_shard_doc": "asc"}])
        self.assertNotIn("_id", str(first["sort"]))
        self.assertEqual(first["size"], FRAGMENT_PAGE_SIZE)
        self.assertLess(first["size"], 5000)
        self.assertEqual(first["_source"], FRAGMENT_SOURCE_FIELDS)
        self.assertNotIn("search_after", first)
        self.assertEqual(second["search_after"], full_page[-1]["sort"])
        self.assertNotIn("ScriptBlockText", str(first["_source"]))
        es.close_point_in_time.assert_called_once_with(body={"id": "pit-2"})

    def test_returns_empty_list_when_pit_returns_404(self):
        class NotFound(Exception):
            status_code = 404

        es = MagicMock()
        es.open_point_in_time.side_effect = NotFound("index_not_found_exception")
        hits = search_4104_fragment_hits(es, case_name="contoso", system_name="WS-01")
        self.assertEqual(hits, [])
        es.search.assert_not_called()
