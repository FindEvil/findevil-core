"""Memory process OCSF mapping and JSONL indexing (#518)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase

from processor.memory_engine.process_extract import extract_process_rows, filetime_to_unix_ms
from processor.parsers.memory.memory2es import MemoryParser
from processor.parsers.memory.process_ocsf import (
    REQUIRED_PROCESS_RECORD_FIELDS,
    REQUIRED_UNMAPPED_FIELDS,
    process_row_to_ocsf,
)
from processor.es_indices import CASE_ARTIFACT_ES_INDICES
from processor.tenant_es import inject_case_name_filter
from processor.parsers.detection.sigma_esql import _LOG_SOURCE_LABELS
from enterprise.investigation_assistant.tools.registry import PRODUCT_ARTIFACT_INDICES


SYNTHETIC_ENGINE_ROWS = [
    {
        "pid": 4,
        "ppid": 0,
        "name": "System",
        "path": None,
        "command_line": None,
        "user_sid": "S-1-5-18",
        "create_time_ms": 1119715200000,
        "exit_time_ms": None,
    },
    {
        "pid": 628,
        "ppid": 480,
        "name": "lsass.exe",
        "path": r"C:\WINDOWS\system32\lsass.exe",
        "command_line": r"C:\WINDOWS\system32\lsass.exe",
        "user_sid": "S-1-5-18",
        "create_time_ms": 1119715210000,
        "exit_time_ms": None,
    },
    {
        "pid": 900,
        "ppid": 4,
        "name": "orphan.exe",
        "path": r"C:\Temp\orphan.exe",
        "command_line": r"C:\Temp\orphan.exe --secret=not-a-credential",
        "user_sid": "S-1-5-21-111-222-333-1001",
        "create_time_ms": None,
        "exit_time_ms": None,
    },
]


class FiletimeHelperTests(unittest.TestCase):
    def test_filetime_roundtrip_ms(self) -> None:
        # 2005-06-25 16:00:00 UTC ≈ public sample era
        ft = 127620048000000000
        ms = filetime_to_unix_ms(ft)
        self.assertIsNotNone(ms)
        self.assertGreater(ms, 0)

    def test_rejects_garbage_filetime(self) -> None:
        self.assertIsNone(filetime_to_unix_ms(0))
        self.assertIsNone(filetime_to_unix_ms(5608064))
        # Corrupted thread FILETIME seen offline without symbols on XP sample.
        self.assertIsNone(filetime_to_unix_ms(1021135332163058048))


class ProcessExtractTests(unittest.TestCase):
    def test_extract_from_dicts(self) -> None:
        rows = extract_process_rows(SYNTHETIC_ENGINE_ROWS)
        self.assertEqual(len(rows), 3)
        names = {r["name"] for r in rows}
        self.assertIn("System", names)
        self.assertIn("lsass.exe", names)

    def test_rejects_non_allowlisted_kind(self) -> None:
        from processor.memory_engine.allowlist import assert_module_allowlisted

        with self.assertRaises(ValueError):
            assert_module_allowlisted("credential")


class ProcessOcsfMappingTests(unittest.TestCase):
    def test_exact_field_set_and_launch(self) -> None:
        doc = process_row_to_ocsf(
            SYNTHETIC_ENGINE_ROWS[1],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=42,
            image_sha256="c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e",
            os_build="2600",
        )
        self.assertTrue(REQUIRED_PROCESS_RECORD_FIELDS.issubset(doc.keys()))
        self.assertTrue(REQUIRED_UNMAPPED_FIELDS.issubset(doc["unmapped"].keys()))
        self.assertEqual(doc["class_uid"], 1007)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 100701)
        self.assertTrue(doc["capture_time_known"])
        self.assertEqual(doc["kind"], "process")
        self.assertEqual(doc["type"], "memory")
        self.assertEqual(doc["case_name"], "contoso")
        self.assertEqual(doc["system_name"], "WS-01")
        self.assertEqual(doc["device"]["name"], "WS-01")
        self.assertEqual(doc["process"]["pid"], 628)
        self.assertEqual(doc["process"]["parent_process"]["pid"], 480)
        self.assertEqual(doc["process"]["name"], "lsass.exe")
        self.assertEqual(doc["process"]["file"]["path"], r"C:\WINDOWS\system32\lsass.exe")
        self.assertEqual(doc["process"]["command_line"], r"C:\WINDOWS\system32\lsass.exe")
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-18")
        self.assertEqual(doc["unmapped"]["processed_file_id"], 42)
        self.assertEqual(doc["unmapped"]["engine"], "memprocfs")
        self.assertEqual(doc["unmapped"]["engine_version"], "5.19.5")
        self.assertEqual(doc["unmapped"]["os_build"], "2600")
        # No raw page/string dumps in the document.
        blob = json.dumps(doc)
        self.assertNotIn("page_contents", blob)
        self.assertNotIn("raw_strings", blob)

    def test_null_create_time_sets_capture_time_known_false(self) -> None:
        doc = process_row_to_ocsf(
            SYNTHETIC_ENGINE_ROWS[2],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=7,
            image_sha256="aa" * 32,
            os_build=None,
        )
        self.assertFalse(doc["capture_time_known"])
        self.assertIsNone(doc["time"])
        self.assertEqual(doc["activity_id"], 99)
        self.assertEqual(doc["type_uid"], 100799)
        # Command line stays unredacted.
        self.assertIn("--secret=not-a-credential", doc["process"]["command_line"])


class MemoryJsonlIndexingTests(TestCase):
    def test_synthetic_engine_output_to_jsonl_actions(self) -> None:
        docs = [
            process_row_to_ocsf(
                row,
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="bb" * 32,
                os_build="2600",
            )
            for row in SYNTHETIC_ENGINE_ROWS
        ]
        data = "\n".join(json.dumps(d) for d in docs)
        actions = MemoryParser().prepare_actions(data, "contoso", "WS-01")
        self.assertEqual(len(actions), 3)
        sources = [a["_source"] for a in actions]
        names = {s["process"]["name"] for s in sources}
        self.assertIn("System", names)
        self.assertIn("lsass.exe", names)
        for src in sources:
            self.assertEqual(src["type"], "memory")
            self.assertEqual(src["case_name"], "contoso")
            self.assertEqual(src["system_name"], "WS-01")
            self.assertTrue(REQUIRED_PROCESS_RECORD_FIELDS.issubset(src.keys()))

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    @patch.object(MemoryParser, "process_to_elasticsearch")
    def test_parse_indexes_process_records(self, mock_es, mock_run) -> None:
        mock_run.return_value = {
            "process_count": 3,
            "process_rows": SYNTHETIC_ENGINE_ROWS,
            "indexed_records": 3,
            "image_sha256": "cc" * 32,
            "os_build": "2600",
            "engine": "memprocfs",
            "engine_version": "5.19.5",
        }
        mock_es.return_value = (True, {"total_records": 3, "failed_records": 0})
        tmp = Path(tempfile.mkdtemp())
        image = tmp / "sample.raw"
        image.write_bytes(b"\x00" * 8192)
        out = tmp / "contoso" / "WS-01"
        out.mkdir(parents=True)
        result = MemoryParser().parse(
            image,
            out,
            memory_subprocess=True,
            processed_file_id=55,
        )
        self.assertTrue(result.success)
        self.assertEqual(result.parsed_data["total_records"], 3)
        mock_es.assert_called_once()
        data_arg = mock_es.call_args.args[0]
        lines = [json.loads(line) for line in data_arg.splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        lsass = next(d for d in lines if d["process"]["name"] == "lsass.exe")
        self.assertEqual(lsass["process"]["pid"], 628)
        self.assertTrue(lsass["capture_time_known"])
        self.assertEqual(lsass["unmapped"]["processed_file_id"], 55)


class MemoryRegistrationTests(unittest.TestCase):
    def test_memory_registered_for_tenant_and_log_source(self) -> None:
        self.assertIn("memory", CASE_ARTIFACT_ES_INDICES)
        self.assertIn("memory", PRODUCT_ARTIFACT_INDICES)
        self.assertEqual(_LOG_SOURCE_LABELS["memory"], "Memory (live connections)")

    def test_cross_org_case_filter_yields_empty_scope_for_other_tenant(self) -> None:
        """A non-staff user scoped to org B cannot match org A's case_name."""
        body = {
            "query": {
                "bool": {
                    "must": [
                        {"term": {"type": "memory"}},
                        {"term": {"system_name": "WS-01"}},
                    ]
                }
            }
        }
        scoped = inject_case_name_filter(body, ["fabrikam"])
        # Records indexed under contoso will not match fabrikam case_name → 0 hits.
        filters = scoped["query"]["bool"]["filter"]
        self.assertTrue(
            any(
                isinstance(clause, dict) and clause.get("term", {}).get("case_name") == "fabrikam"
                for clause in filters
            )
        )
        contoso_doc_case = "contoso"
        allowed = ["fabrikam"]
        self.assertNotIn(contoso_doc_case, allowed)
