"""Unit tests for promote_evtx_ocsf_identity helpers (evtx_raw heal / 4798 redispatch)."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from processor.management.commands.promote_evtx_ocsf_identity import (
    _ensure_evtx_event_data_from_raw,
    _evtx_event_data_incomplete,
    _needs_promotion,
    _raw_event_from_evtx_raw,
    _raw_event_from_source,
)
from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf

_DOSSIER = (
    Path(__file__).resolve().parent
    / "parsers"
    / "evtx"
    / "event_dossiers"
    / "4798"
    / "sample_4798_raw.json"
)


class PromoteEvtxOcsfIdentityHelpersTest(unittest.TestCase):
    def test_incomplete_event_data_detection(self) -> None:
        self.assertTrue(_evtx_event_data_incomplete(None))
        self.assertTrue(_evtx_event_data_incomplete({}))
        self.assertTrue(_evtx_event_data_incomplete({"_data_blob": "x"}))
        self.assertFalse(
            _evtx_event_data_incomplete({"SubjectUserName": "alice", "TargetUserName": "bob"})
        )

    def test_heal_evtx_event_data_from_evtx_raw(self) -> None:
        raw = json.loads(_DOSSIER.read_text(encoding="utf-8"))
        src = {
            "metadata": {"event_code": "4798"},
            "unmapped": {"evtx_event_data": {}},
            "evtx_raw": raw,
            "device": {"name": "WS-01.contoso.com"},
        }
        self.assertTrue(_needs_promotion(src))
        rebuilt = _raw_event_from_source(src)
        self.assertIsNotNone(rebuilt)
        self.assertEqual(_raw_event_from_evtx_raw(src), rebuilt)
        _ensure_evtx_event_data_from_raw(src, rebuilt)
        ed = src["unmapped"]["evtx_event_data"]
        self.assertEqual(ed.get("SubjectUserName"), "alice")
        self.assertEqual(ed.get("TargetUserName"), "Administrator")
        self.assertIn("CallerProcessName", ed)

    def test_4798_needs_promotion_without_target_user(self) -> None:
        src = {
            "metadata": {"event_code": "4798", "mapping_version": "2.3"},
            "device": {"hostname": "WS-01", "name": "WS-01", "os": {"type": "Windows"}},
            "unmapped": {
                "evtx_event_data": {
                    "SubjectUserName": "alice",
                    "TargetUserName": "bob",
                    "CallerProcessName": "C:\\Tools\\SharpHound.exe",
                },
                "logon_id": "0xabc123",
            },
            "actor": {
                "user": {"uid": "S-1-5-21-111-222-333-1001", "name": "alice"},
                "session": {"uid": "0xabc123"},
            },
        }
        # Missing process + target user → needs promotion
        self.assertTrue(_needs_promotion(src))
        fresh = evtx_to_ocsf(json.loads(_DOSSIER.read_text(encoding="utf-8")))
        self.assertEqual(fresh["user"]["name"], "administrator")
        self.assertIn("explorer.exe", (fresh.get("process") or {}).get("name") or "")

    def test_rdpclient_1024_redispatch_from_preserved(self) -> None:
        """Generic 1008 docs with Name/Value EventData promote to RDP 4005 endpoints."""
        from processor.management.commands.promote_evtx_ocsf_identity import (
            _merge_redispatch,
        )

        src = {
            "class_uid": 1008,
            "type_uid": 100899,
            "activity_id": 99,
            "category_uid": 1,
            "device": {
                "name": "WS-01.contoso.com",
                "hostname": "WS-01",
                "domain": "contoso.com",
                "os": {"type": "Windows"},
            },
            "metadata": {"event_code": "1024", "mapping_version": "2.7"},
            "unmapped": {
                "channel": "Microsoft-Windows-TerminalServices-RDPClient/Operational",
                "event_id": 1024,
                "evtx_event_data": {
                    "Name": "Server Name",
                    "Value": "10.0.0.22",
                    "CustomLevel": "Info",
                },
                "evtx_system": {
                    "channel": "Microsoft-Windows-TerminalServices-RDPClient/Operational",
                    "computer": "WS-01.contoso.com",
                    "event_id": 1024,
                    "keywords": "0x4000000000000000",
                    "system_time": "2024-11-08T16:36:12.899659Z",
                    "event_record_id": 1369,
                    "provider_name": "Microsoft-Windows-TerminalServices-RDPClient",
                },
            },
            "actor": {"user": {"uid": "S-1-5-21-111-222-333-1001", "name": "alice"}},
        }
        self.assertTrue(_needs_promotion(src))
        raw = _raw_event_from_source(src)
        self.assertIsNotNone(raw)
        fresh = evtx_to_ocsf(raw)
        _merge_redispatch(src, fresh)
        self.assertEqual(src["class_uid"], 4005)
        self.assertEqual(src["type_uid"], 400501)
        self.assertEqual(src["src_endpoint"]["hostname"], "WS-01")
        self.assertEqual(src["dst_endpoint"]["ip"], "10.0.0.22")
        self.assertEqual(src["unmapped"]["rdp_role"], "client")
        self.assertEqual(src["message"], "RDP client connecting from WS-01 to 10.0.0.22")
        self.assertNotIn("disposition_id", src)


if __name__ == "__main__":
    unittest.main()
