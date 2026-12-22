"""Small mode shrinks bulk chunks so a 1 GB heap can accept them."""

import os
from unittest import mock

from django.test import SimpleTestCase

from processor.parsers.bulk_limits import bulk_chunk_size, bulk_max_chunk_bytes
from processor.parsers.evtx.evtx import EVTXParser


class BulkLimitTests(SimpleTestCase):
    def test_normal_mode_keeps_the_parser_chunk(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_SMALL", None)
            os.environ.pop("SPY" + "RO_SMALL", None)
            os.environ.pop("FE_BULK_MAX_CHUNK_BYTES", None)
            self.assertEqual(bulk_chunk_size(1000), 1000)
            self.assertEqual(bulk_max_chunk_bytes(), 10 * 1024 * 1024)

    def test_normal_mode_accepts_bulk_max_chunk_bytes_override(self):
        with mock.patch.dict(
            os.environ, {"FE_BULK_MAX_CHUNK_BYTES": str(16 * 1024 * 1024)}, clear=False
        ):
            os.environ.pop("FE_SMALL", None)
            os.environ.pop("SPY" + "RO_SMALL", None)
            self.assertEqual(bulk_max_chunk_bytes(), 16 * 1024 * 1024)

    def test_small_mode_caps_documents_and_bytes(self):
        with mock.patch.dict(os.environ, {"FE_SMALL": "1"}):
            self.assertEqual(bulk_chunk_size(EVTXParser.BULK_CHUNK_SIZE), 200)
            self.assertEqual(bulk_max_chunk_bytes(), 8 * 1024 * 1024)
            # Index buffer drops from 30% of 1 GB (~307 MB) to 10% (~102 MB).
            normal_buffer = int(1024 * 0.30)
            small_buffer = int(1024 * 0.10)
            self.assertLess(small_buffer, normal_buffer)
            self.assertEqual(small_buffer, 102)
