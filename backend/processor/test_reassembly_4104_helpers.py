"""Unit tests for shared 4104 reassembly helpers (filename + provenance)."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.parsers.detection.reassembly_4104 import (
    ReassembledScript,
    build_4104_reassemblies,
    compute_reassembled_doc_id,
    filevault_metadata_for_4104,
    vault_filename_for_4104,
)


class Reassembly4104SharedHelpersTests(SimpleTestCase):
    def test_vault_filename_prefers_path_basename(self):
        name = vault_filename_for_4104(
            r"C:\Windows\TEMP\SDIAG_abc\CL_Utility.ps1",
            "sb-uid-1",
        )
        self.assertEqual(name, "CL_Utility.ps1")

    def test_vault_filename_falls_back_to_script_block_id(self):
        name = vault_filename_for_4104(None, "92e0b625-f173-44b3-947c-3c5d9326025a")
        self.assertTrue(name.endswith(".ps1"))
        self.assertIn("92e0b625", name)

    def test_build_reassemblies_concat_and_path(self):
        hits = [
            {
                "_id": "frag-1",
                "_source": {
                    "time": 1673825305288,
                    "script": {"uid": "sb-1", "script_content": "Write-Host 1;"},
                    "unmapped": {
                        "message_number": 1,
                        "message_total": 2,
                        "evtx_event_data": {
                            "MessageNumber": 1,
                            "MessageTotal": 2,
                            "Path": r"C:\Temp\demo.ps1",
                            "ScriptBlockText": "Write-Host 1;",
                        },
                    },
                },
            },
            {
                "_id": "frag-2",
                "_source": {
                    "time": 1673825305289,
                    "script": {"uid": "sb-1", "script_content": "Write-Host 2;"},
                    "unmapped": {
                        "message_number": 2,
                        "message_total": 2,
                        "evtx_event_data": {
                            "MessageNumber": 2,
                            "MessageTotal": 2,
                            "ScriptBlockText": "Write-Host 2;",
                        },
                    },
                },
            },
        ]
        items = build_4104_reassemblies(hits)
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item.combined_text, "Write-Host 1;Write-Host 2;")
        self.assertEqual(item.reassembly_status, "complete")
        self.assertEqual(item.path_hint, r"C:\Temp\demo.ps1")
        self.assertEqual(item.fragment_ids, ["frag-1", "frag-2"])

        meta = filevault_metadata_for_4104(item, case_name="contoso", system_name="WS-01")
        self.assertEqual(meta["script_block_id"], "sb-1")
        self.assertEqual(
            meta["reassembled_doc_id"],
            compute_reassembled_doc_id("contoso", "WS-01", "sb-1"),
        )
        self.assertEqual(meta["index"], "evtx")
        self.assertTrue(str(meta["event_time"]).startswith("2023-01-15"))

    def test_partial_status_when_missing_fragments(self):
        hits = [
            {
                "_id": "frag-a",
                "_source": {
                    "script": {"uid": "sb-partial", "script_content": "part"},
                    "unmapped": {
                        "message_number": 1,
                        "message_total": 3,
                        "evtx_event_data": {"MessageNumber": 1, "MessageTotal": 3},
                    },
                },
            }
        ]
        items = build_4104_reassemblies(hits)
        self.assertEqual(items[0].reassembly_status, "partial")
        self.assertIsInstance(items[0], ReassembledScript)
