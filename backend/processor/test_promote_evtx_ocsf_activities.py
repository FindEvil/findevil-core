"""Unit tests for promote_evtx_ocsf_activities management command helpers."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.management.commands.promote_evtx_ocsf_activities import build_promotion_patch


class PromoteEvtxOcsfActivitiesTest(SimpleTestCase):
    def test_promotes_4688_from_evtx_event_data_without_evtx_raw(self) -> None:
        source = {
            "class_uid": 1008,
            "device": {"name": "WS-01"},
            "metadata": {
                "log_name": "Security",
                "event_code": "4688",
                "original_time": "2026-07-17T01:33:32Z",
            },
            "unmapped": {
                "channel": "Security",
                "event_id": 4688,
                "evtx_system": {
                    "channel": "Security",
                    "computer": "WS-01",
                    "event_id": 4688,
                    "system_time": "2026-07-17T01:33:32Z",
                },
                "evtx_event_data": {
                    "NewProcessId": "0x200",
                    "NewProcessName": r"C:\Windows\System32\whoami.exe",
                    "ProcessId": "0x100",
                    "ParentProcessName": r"C:\Windows\System32\cmd.exe",
                    "CommandLine": "whoami /all",
                },
            },
        }
        patch = build_promotion_patch(source)
        self.assertIsNotNone(patch)
        assert patch is not None
        self.assertEqual(patch["class_uid"], 1007)
        self.assertEqual(patch["type_uid"], 100701)
        self.assertEqual(patch["activity_id"], 1)
        self.assertEqual(patch["process"]["name"], "whoami.exe")
        self.assertEqual(patch["process"]["pid"], 0x200)
        self.assertEqual(patch["process"]["parent_process"]["pid"], 0x100)

    def test_skips_unrelated_event_log_event(self) -> None:
        source = {
            "class_uid": 1008,
            "metadata": {"log_name": "Application", "event_code": "1000"},
            "unmapped": {
                "channel": "Application",
                "event_id": 1000,
                "evtx_system": {
                    "channel": "Application",
                    "event_id": 1000,
                    "system_time": "2026-07-17T01:33:32Z",
                },
                "evtx_event_data": {},
            },
        }
        self.assertIsNone(build_promotion_patch(source))
