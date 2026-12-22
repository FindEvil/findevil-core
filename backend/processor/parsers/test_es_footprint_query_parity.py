"""Query parity across footprint mapping variants (#670 AC-2)."""

from __future__ import annotations

import copy
import unittest
import uuid

from django.test import SimpleTestCase

from processor.elasticsearch_client import elasticsearch_client_from_settings
from processor.parsers.es_footprint import FOOTPRINT_VARIANTS, prepare_index_body_for_variant
from processor.parsers.es_footprint_queries import (
    CASE_NAME,
    EVTX_FOOTPRINT_QUERIES,
    MFT_FOOTPRINT_QUERIES,
    SYSTEM_NAME,
    aggregation_bucket_keys,
    hit_total,
    top_hit_ids,
)
from processor.parsers.evtx.evtx import EVTXParser
from processor.parsers.evtx.evtx_ocsf import compute_evtx_document_id, evtx_to_ocsf
from processor.parsers.evtx.test_evtx_es_integration import _tier1_4624_raw
from processor.parsers.mft.mft2es import MFTParser
from processor.parsers.search_blob import attach_search_blob


def _es_available() -> bool:
    try:
        return elasticsearch_client_from_settings().ping()
    except Exception:
        return False


def _synthetic_mft_doc() -> dict:
    doc = {
        "@timestamp": "2024-01-15T12:00:00Z",
        "type": "mft",
        "case_name": CASE_NAME,
        "system_name": SYSTEM_NAME,
        "class_uid": 1001,
        "type_uid": 100101,
        "activity_id": 1,
        "category_uid": 1,
        "severity_id": 1,
        "time": 1705320000000,
        "file": {
            "name": "notepad.exe",
            "path": "C:\\Windows\\System32\\notepad.exe",
            "created_time": "2024-01-01T00:00:00Z",
            "size": 1234,
        },
        "device": {"name": "ws-01"},
        "unmapped": {"is_ads": False},
    }
    attach_search_blob(doc)
    return doc


def _synthetic_evtx_doc() -> tuple[dict, str]:
    raw = _tier1_4624_raw()
    ocsf = evtx_to_ocsf(raw)
    ocsf["case_name"] = CASE_NAME
    ocsf["system_name"] = SYSTEM_NAME
    ocsf["type"] = "evtx"
    ocsf["@timestamp"] = "2024-11-08T16:36:12.899659Z"
    attach_search_blob(ocsf)
    doc_id = compute_evtx_document_id(ocsf, CASE_NAME, SYSTEM_NAME, raw)
    return ocsf, doc_id


@unittest.skipUnless(_es_available(), "Elasticsearch not available")
class FootprintQueryParityEvtxTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.es = elasticsearch_client_from_settings()
        cls.base_mapping = EVTXParser().get_index_mapping()
        cls.evtx_doc, cls.evtx_id = _synthetic_evtx_doc()
        cls.index_by_variant: dict[str, str] = {}
        for variant in FOOTPRINT_VARIANTS:
            index = f"footprint-ac2-evtx-{variant}-{uuid.uuid4().hex[:8]}"
            body = prepare_index_body_for_variant(
                "evtx-v2", copy.deepcopy(cls.base_mapping), variant
            )
            cls.es.indices.create(index=index, body=body)
            cls.es.index(index=index, id=cls.evtx_id, body=cls.evtx_doc, refresh=True)
            cls.index_by_variant[variant] = index

    @classmethod
    def tearDownClass(cls) -> None:
        for index in cls.index_by_variant.values():
            try:
                cls.es.indices.delete(index=index, ignore=[404])
            except Exception:
                pass

    def _compare_variant(self, variant: str, name: str, body: dict) -> None:
        baseline_index = self.index_by_variant["baseline"]
        variant_index = self.index_by_variant[variant]
        baseline_resp = self.es.search(index=baseline_index, body=body)
        variant_resp = self.es.search(index=variant_index, body=body)
        self.assertEqual(
            hit_total(baseline_resp),
            hit_total(variant_resp),
            f"{name}: hit count mismatch for {variant}",
        )
        self.assertEqual(
            top_hit_ids(baseline_resp),
            top_hit_ids(variant_resp),
            f"{name}: top hits mismatch for {variant}",
        )
        if "aggs" in body:
            for agg_name in body["aggs"]:
                self.assertEqual(
                    aggregation_bucket_keys(baseline_resp, agg_name),
                    aggregation_bucket_keys(variant_resp, agg_name),
                    f"{name}: agg {agg_name} mismatch for {variant}",
                )

    def test_all_evtx_queries_match_every_variant(self) -> None:
        for variant in FOOTPRINT_VARIANTS:
            if variant == "baseline":
                continue
            for name, body in EVTX_FOOTPRINT_QUERIES:
                with self.subTest(variant=variant, query=name):
                    self._compare_variant(variant, name, copy.deepcopy(body))


@unittest.skipUnless(_es_available(), "Elasticsearch not available")
class FootprintQueryParityMftTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.es = elasticsearch_client_from_settings()
        cls.base_mapping = MFTParser().get_index_mapping()
        cls.mft_doc = _synthetic_mft_doc()
        cls.mft_id = "mft-footprint-ac2-1"
        cls.index_by_variant: dict[str, str] = {}
        for variant in FOOTPRINT_VARIANTS:
            index = f"footprint-ac2-mft-{variant}-{uuid.uuid4().hex[:8]}"
            body = prepare_index_body_for_variant("mft", copy.deepcopy(cls.base_mapping), variant)
            cls.es.indices.create(index=index, body=body)
            cls.es.index(index=index, id=cls.mft_id, body=cls.mft_doc, refresh=True)
            cls.index_by_variant[variant] = index

    @classmethod
    def tearDownClass(cls) -> None:
        for index in cls.index_by_variant.values():
            try:
                cls.es.indices.delete(index=index, ignore=[404])
            except Exception:
                pass

    def test_all_mft_queries_match_every_variant(self) -> None:
        baseline_index = self.index_by_variant["baseline"]
        for variant in FOOTPRINT_VARIANTS:
            if variant == "baseline":
                continue
            variant_index = self.index_by_variant[variant]
            for name, body in MFT_FOOTPRINT_QUERIES:
                with self.subTest(variant=variant, query=name):
                    baseline_resp = self.es.search(index=baseline_index, body=copy.deepcopy(body))
                    variant_resp = self.es.search(index=variant_index, body=copy.deepcopy(body))
                    self.assertEqual(hit_total(baseline_resp), hit_total(variant_resp), name)
                    self.assertEqual(top_hit_ids(baseline_resp), top_hit_ids(variant_resp), name)
