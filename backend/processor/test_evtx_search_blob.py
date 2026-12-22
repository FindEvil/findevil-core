"""EVTX search_blob mapping + EventData flatten for classic search."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.parsers.evtx.evtx import (
    EVTXParser,
    _flatten_event_data_leaves,
    _sanitize_ocsf_for_index,
)
from processor.parsers.ocsf_field_mappings import EVTX_INDEX_MAPPING_VERSION
from processor.parsers.search_blob import (
    SEARCH_BLOB_MAX_BYTES,
    build_search_blob,
    merge_search_blob_mapping,
)


class EvtxSearchBlobMappingTests(SimpleTestCase):
    def test_index_mapping_declares_search_blob(self):
        mapping = EVTXParser().get_index_mapping()
        props = mapping["mappings"]["properties"]
        self.assertIn("search_blob", props)
        self.assertEqual(props["search_blob"].get("type"), "text")
        self.assertEqual(
            props["search_blob"].get("fields", {}).get("wildcard"),
            {"type": "wildcard", "ignore_above": 8192},
        )
        self.assertFalse(mapping["mappings"].get("dynamic"))

    def test_index_mapping_declares_analyst_tags(self):
        """dynamic:false requires an explicit tags field or triage filters miss EVTX."""
        mapping = EVTXParser().get_index_mapping()
        props = mapping["mappings"]["properties"]
        self.assertEqual(props.get("tags"), {"type": "keyword"})

    def test_mapping_version_includes_search_blob_fix(self):
        self.assertGreaterEqual(
            tuple(int(p) for p in EVTX_INDEX_MAPPING_VERSION.split(".")),
            (2, 11),
        )

    def test_merge_adds_wildcard_subfield_to_existing_text_mapping(self):
        mapping = {"mappings": {"properties": {"search_blob": {"type": "text"}}}}
        merge_search_blob_mapping(mapping)
        self.assertEqual(
            mapping["mappings"]["properties"]["search_blob"],
            {
                "type": "text",
                "fields": {"wildcard": {"type": "wildcard", "ignore_above": 8192}},
            },
        )

    def test_flatten_user_data_logon_id_leaf(self):
        flat = _flatten_event_data_leaves(
            {
                "UserData": {
                    "LogFileCleared": {
                        "SubjectLogonId": "0x5e37600",
                        "SubjectUserName": "Administrator",
                    }
                }
            }
        )
        self.assertEqual(flat["UserData.LogFileCleared.SubjectLogonId"], "0x5e37600")
        self.assertEqual(flat["UserData.LogFileCleared.SubjectUserName"], "Administrator")

    def test_search_blob_is_capped_at_eight_kilobytes(self):
        blob = build_search_blob({"script": "A" * 20000})
        self.assertLessEqual(len(blob.encode("utf-8")), SEARCH_BLOB_MAX_BYTES)
        self.assertEqual(SEARCH_BLOB_MAX_BYTES, 8192)

    def test_sanitize_projects_leaf_event_data(self):
        doc = {
            "unmapped": {
                "evtx_event_data": {"UserData": {"LogFileCleared": {"SubjectLogonId": "0xabc"}}}
            }
        }
        out = _sanitize_ocsf_for_index(doc)
        self.assertEqual(out["event_data"]["UserData.LogFileCleared.SubjectLogonId"], "0xabc")
