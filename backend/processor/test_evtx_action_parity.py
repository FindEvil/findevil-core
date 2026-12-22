"""Unit tests for EVTX action-stream parity harness (#364 E3)."""

from __future__ import annotations

import json
import os
from unittest import mock

from django.test import SimpleTestCase

from processor.parsers.search_blob import attach_search_blob
from processor.testbed.evtx_action_parity import (
    CASE_NAME,
    PARITY_INGEST_ISO,
    SYSTEM_NAME,
    actions_from_jsonl_text,
    actions_from_ocsf_bulk_text,
    python_vs_python_jsonl_parity,
    synthetic_tier1_jsonl_fixtures,
)
from processor.testbed.mft_action_parity import ActionStream, compare_action_streams


class EvtxParityHarnessTests(SimpleTestCase):
    def test_actions_from_jsonl_uses_parity_ingest(self):
        raw = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "WS-01",
                    "EventID": 4624,
                    "EventRecordID": 42,
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
                },
                "EventData": {"TargetUserName": "alice", "LogonType": 3},
            }
        }
        jsonl = json.dumps(raw) + "\n"
        with mock.patch.dict(os.environ, {"FE_EVTX_PARITY_INGEST_TIME": PARITY_INGEST_ISO}):
            actions = actions_from_jsonl_text(jsonl)
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_index"], "evtx")
        ingest = actions[0]["_source"].get("metadata", {}).get("ingest_time")
        self.assertEqual(ingest, PARITY_INGEST_ISO)

    def test_tier1_jsonl_self_check_passes(self):
        for name, jsonl in synthetic_tier1_jsonl_fixtures().items():
            result = python_vs_python_jsonl_parity(jsonl, label=name)
            self.assertTrue(result.ok, msg=(name, result.mismatches))

    def test_ocsf_bulk_line_parser(self):
        src = {
            "class_uid": 3002,
            "time": 1_700_000_000_000,
            "@timestamp": "2023-11-14T22:13:20+00:00",
            "case_name": CASE_NAME,
            "system_name": SYSTEM_NAME,
        }
        attach_search_blob(src)
        line = json.dumps("evtx-doc-1") + "\t" + json.dumps(src, ensure_ascii=False)
        actions = actions_from_ocsf_bulk_text(line)
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["_id"], "evtx-doc-1")
        self.assertEqual(actions[0]["_source"]["case_name"], CASE_NAME)

    def test_compare_detects_search_blob_mismatch(self):
        src = {
            "class_uid": 3002,
            "time": 1,
            "@timestamp": "t",
            "case_name": CASE_NAME,
            "system_name": SYSTEM_NAME,
            "unmapped": {},
        }
        left_src = dict(src)
        right_src = dict(src)
        attach_search_blob(left_src)
        attach_search_blob(right_src)
        right_src["search_blob"] += "X"
        left = ActionStream(
            exit_code=0,
            actions=[{"_index": "evtx", "_id": "a", "_source": left_src}],
        )
        right = ActionStream(
            exit_code=0,
            actions=[{"_index": "evtx", "_id": "a", "_source": right_src}],
        )
        result = compare_action_streams(left, right)
        self.assertFalse(result.ok)
        self.assertTrue(any(m.kind == "search_blob" for m in result.mismatches))
