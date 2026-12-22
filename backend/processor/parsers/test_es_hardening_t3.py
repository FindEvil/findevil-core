"""Unit tests for T3 Elasticsearch hardening: bulk failure safety, single-node defaults, refreshes."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.parsers.base_parser import BaseParser
from processor.parsers.detection.reassembly_4104 import reassemble_4104_fragments
from processor.parsers.es_index_settings import (
    apply_default_index_settings,
    refresh_es_indices,
)
from processor.parsers.mft.mft2es import MFTParser


class _StubParser(BaseParser):
    INDEX_NAME = "stub_index"

    def parse(self, input_file, output_file):  # pragma: no cover - unused in unit tests
        raise NotImplementedError

    def get_index_mapping(self):  # pragma: no cover - unused in unit tests
        return {"mappings": {"properties": {}}}

    def prepare_actions(self, data, case_name, system_name):  # pragma: no cover
        return []


class BaseParserBulkSafetyTests(SimpleTestCase):
    def test_partial_failure_does_not_resend_batch(self):
        mock_es = MagicMock()
        parser = _StubParser(es_client=mock_es)
        actions = [
            {"_index": "stub", "_id": "1", "_source": {"a": 1}},
            {"_index": "stub", "_id": "2", "_source": {"a": 2}},
            {"_index": "stub", "_id": "3", "_source": {"a": 3}},
        ]
        bulk_errors = [
            {"index": {"_id": "2", "error": {"type": "mapper_parsing_exception", "reason": "bad"}}}
        ]

        with (
            patch("processor.parsers.base_parser.helpers.bulk", return_value=(2, bulk_errors)) as p,
            self.assertLogs("processor.parsers.base_parser", level="ERROR") as logs,
        ):
            success, failed = parser.bulk_index_documents(actions, chunk_size=10)

        p.assert_called_once()
        self.assertFalse(p.call_args.kwargs["stats_only"])
        self.assertEqual((success, failed), (2, 1))
        self.assertTrue(any("Failed to index 1 documents" in msg for msg in logs.output))
        self.assertTrue(any("mapper_parsing_exception" in msg for msg in logs.output))


class SingleNodeIndexSettingsTests(SimpleTestCase):
    def test_high_volume_indices_receive_zero_replicas_and_30s_refresh(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_SMALL", None)
            os.environ.pop("FE_ES_NUMBER_OF_REPLICAS", None)
            os.environ.pop("FE_ES_REFRESH_INTERVAL", None)
            for idx in ("mft", "evtx-v2", "usnjrnl", "iis"):
                mapping: dict = {"mappings": {"properties": {}}}
                apply_default_index_settings(idx, mapping)
                self.assertEqual(
                    mapping["settings"],
                    {"number_of_replicas": 0, "refresh_interval": "30s"},
                    msg=idx,
                )

    def test_non_high_volume_index_sets_replicas_without_30s_refresh(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FE_SMALL", None)
            os.environ.pop("FE_ES_NUMBER_OF_REPLICAS", None)
            mapping: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("findings-v1", mapping)
            self.assertEqual(mapping["settings"], {"number_of_replicas": 0})

    def test_env_overrides_and_small_mode(self):
        with patch.dict(
            os.environ,
            {"FE_ES_NUMBER_OF_REPLICAS": "1", "FE_ES_REFRESH_INTERVAL": "60s"},
            clear=False,
        ):
            os.environ.pop("FE_SMALL", None)
            mapping: dict = {"mappings": {"properties": {}}}
            apply_default_index_settings("mft", mapping)
            self.assertEqual(
                mapping["settings"],
                {
                    "number_of_replicas": 1,
                    "number_of_shards": 4,
                    "refresh_interval": "60s",
                },
            )

        with patch.dict(os.environ, {"FE_SMALL": "1"}, clear=False):
            mapping_small: dict = {"settings": {"number_of_replicas": 2}, "mappings": {}}
            apply_default_index_settings("mft", mapping_small)
            self.assertEqual(mapping_small["settings"]["number_of_replicas"], 0)


class ExplicitRefreshAndBulkFilterPathTests(SimpleTestCase):
    def test_refresh_es_indices_deduplicates_and_swallows_errors(self):
        mock_es = MagicMock()
        self.assertTrue(refresh_es_indices(mock_es, ["evtx", "evtx", "mft"]))
        mock_es.indices.refresh.assert_called_once_with(
            index="evtx,mft", ignore_unavailable=True, allow_no_indices=True
        )

        mock_es.indices.refresh.side_effect = RuntimeError("timeout")
        with self.assertLogs("processor.parsers.es_index_settings", level="WARNING"):
            self.assertFalse(refresh_es_indices(mock_es, "evtx"))

    def test_mft_send_bulk_ndjson_passes_filter_path(self):
        parser = MFTParser()
        with patch.object(parser, "es") as mock_es:
            mock_es.bulk.return_value = {"errors": False, "items": []}
            parser._send_bulk_ndjson(['{"index":{"_index":"mft","_id":"1"}}', '{"a":1}'])
        mock_es.bulk.assert_called_once()
        self.assertEqual(
            mock_es.bulk.call_args.kwargs.get("filter_path"),
            "errors,items.*.status,items.*.error",
        )

    def test_reassemble_4104_refreshes_evtx_when_derived_docs_written(self):
        mock_es = MagicMock()
        fake_item = MagicMock()
        with (
            patch(
                "processor.parsers.detection.reassembly_4104.search_4104_fragment_hits",
                return_value=[{"_id": "1"}],
            ),
            patch(
                "processor.parsers.detection.reassembly_4104.build_4104_reassemblies",
                return_value=[fake_item],
            ),
            patch(
                "processor.parsers.detection.reassembly_4104.derived_es_doc_from_reassembly",
                return_value=("doc-1", {"case_name": "Acme"}),
            ),
            patch(
                "processor.parsers.detection.reassembly_4104.helpers.bulk",
                return_value=(1, []),
            ),
        ):
            written = reassemble_4104_fragments(mock_es, case_name="Acme", system_name="WS-01")
        self.assertEqual(written, 1)
        mock_es.indices.refresh.assert_called_once_with(
            index="evtx", ignore_unavailable=True, allow_no_indices=True
        )
