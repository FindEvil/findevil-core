"""
Elasticsearch integration tests for EVTX index mapping v2.

Skipped when Elasticsearch is unreachable (CI without ES).
"""

from __future__ import annotations

import json
import os
import unittest
import uuid
from typing import Any, Dict

from django.test import SimpleTestCase

from processor.parsers.evtx.evtx import EVTXParser, INDEX_ALIAS, INDEX_PHYSICAL_V2
from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf, compute_evtx_document_id


def _es_available() -> bool:
    try:
        parser = EVTXParser()
        return parser.es.ping()
    except Exception:
        return False


def _tier1_4624_raw() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Security",
                "Computer": "HOST01",
                "EventID": 4624,
                "EventRecordID": 1001,
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
                "LogonType": 3,
                "IpAddress": "192.168.1.10",
            },
        }
    }


@unittest.skipUnless(_es_available(), "Elasticsearch not available")
class EvtxElasticsearchIntegrationTest(SimpleTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parser = EVTXParser()
        cls.test_case = f"test_evtx_{uuid.uuid4().hex[:8]}"
        cls.test_system = "host01"
        cls.parser.ensure_evtx_v2_index_and_alias()

    def _index_event(self, raw: Dict[str, Any]) -> str:
        ocsf = evtx_to_ocsf(raw)
        ocsf["case_name"] = self.test_case
        ocsf["system_name"] = self.test_system
        ocsf["type"] = "evtx"
        ocsf["@timestamp"] = "2024-11-08T16:36:12.899659Z"
        doc_id = compute_evtx_document_id(ocsf, self.test_case, self.test_system, raw)
        self.parser.es.index(
            index=INDEX_ALIAS,
            id=doc_id,
            body=ocsf,
            refresh=True,
        )
        return doc_id

    def test_metadata_event_code_searchable(self) -> None:
        doc_id = self._index_event(_tier1_4624_raw())
        resp = self.parser.es.search(
            index=INDEX_ALIAS,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": self.test_case}},
                            {"term": {"metadata.event_code": "4624"}},
                        ]
                    }
                },
            },
        )
        hits = resp["hits"]["hits"]
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["_id"], doc_id)

    def test_actor_user_keyword_aggregatable(self) -> None:
        self._index_event(_tier1_4624_raw())
        resp = self.parser.es.search(
            index=INDEX_ALIAS,
            body={
                "size": 0,
                "query": {"term": {"case_name": self.test_case}},
                "aggs": {"users": {"terms": {"field": "actor.user.name.keyword", "size": 10}}},
            },
        )
        buckets = resp["aggregations"]["users"]["buckets"]
        self.assertTrue(any(b["doc_count"] >= 1 for b in buckets))

    def test_logon_type_id_integer_mapping(self) -> None:
        self._index_event(_tier1_4624_raw())
        resp = self.parser.es.search(
            index=INDEX_ALIAS,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": self.test_case}},
                            {"term": {"logon_type_id": 3}},
                        ]
                    }
                },
            },
        )
        self.assertGreaterEqual(resp["hits"]["total"]["value"], 1)

    def test_idempotent_document_id(self) -> None:
        raw = _tier1_4624_raw()
        doc_id_1 = self._index_event(raw)
        doc_id_2 = self._index_event(raw)
        self.assertEqual(doc_id_1, doc_id_2)
        resp = self.parser.es.search(
            index=INDEX_ALIAS,
            body={"query": {"term": {"case_name": self.test_case}}},
        )
        matching = [h for h in resp["hits"]["hits"] if h["_id"] == doc_id_1]
        self.assertEqual(len(matching), 1)

    def test_evtx_v2_mapping_has_metadata_event_code(self) -> None:
        mapping = self.parser.es.indices.get_mapping(index=INDEX_PHYSICAL_V2)
        props = mapping[INDEX_PHYSICAL_V2]["mappings"]["properties"]
        meta_props = props["metadata"]["properties"]
        self.assertIn("event_code", meta_props)
        self.assertEqual(meta_props["event_code"]["type"], "keyword")

    def tearDown(self) -> None:
        try:
            self.parser.es.delete_by_query(
                index=INDEX_ALIAS,
                body={"query": {"term": {"case_name": self.test_case}}},
                refresh=True,
            )
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()
