"""Prod-only shard defaults for evtx-v2 and mft (#665)."""

from __future__ import annotations

import os
from unittest.mock import patch

from django.test import SimpleTestCase

from processor.parsers.es_index_settings import apply_default_index_settings


class ProdShardDefaultsTests(SimpleTestCase):
    def test_local_single_node_untouched(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_ES_NUMBER_OF_REPLICAS", None)
            mapping: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("evtx-v2", mapping)
            self.assertEqual(mapping["settings"]["number_of_replicas"], 0)
            self.assertNotIn("number_of_shards", mapping["settings"])

    def test_prod_cluster_sets_replicas_and_shards(self) -> None:
        with patch.dict(os.environ, {"FE_ES_NUMBER_OF_REPLICAS": "1"}, clear=False):
            os.environ.pop("FE_SMALL", None)
            evtx: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("evtx-v2", evtx)
            self.assertEqual(evtx["settings"]["number_of_replicas"], 1)
            self.assertEqual(evtx["settings"]["number_of_shards"], 6)

            mft: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("mft", mft)
            self.assertEqual(mft["settings"]["number_of_shards"], 4)