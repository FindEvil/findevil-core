"""Offline tests for footprint measure formatting."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.testbed.es_footprint_measure import format_markdown_table


class FootprintMeasureFormatTests(SimpleTestCase):
    def test_markdown_table_has_header_and_ratio(self) -> None:
        rows = [
            {
                "artifact": "evtx-v2",
                "variant": "baseline",
                "raw_input_bytes": 2 * 1024 * 1024,
                "es_primary_bytes": 1024 * 1024,
                "doc_count": 100,
                "raw_to_index_ratio": 0.5,
            }
        ]
        table = format_markdown_table(rows)
        self.assertIn("Raw→index", table)
        self.assertIn("baseline", table)
        self.assertIn("0.50", table)
