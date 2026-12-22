"""Memory suspicious-sign OCSF mapping and JSONL indexing (#520)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase

from processor.memory_engine.allowlist import assert_module_allowlisted
from processor.memory_engine.suspicious_extract import (
    SUSPICIOUS_SIGN_TYPES,
    extract_suspicious_rows,
    is_suspicious_sign_type,
    parse_findevil_text,
)
from processor.parsers.memory.memory2es import MemoryParser
from processor.parsers.memory.module_ocsf import module_row_to_ocsf
from processor.parsers.memory.network_ocsf import network_row_to_ocsf
from processor.parsers.memory.process_ocsf import process_row_to_ocsf
from processor.parsers.memory.suspicious_ocsf import (
    REQUIRED_SUSPICIOUS_RECORD_FIELDS,
    REQUIRED_UNMAPPED_FIELDS as SUSPICIOUS_UNMAPPED,
    suspicious_row_to_ocsf,
)


SYNTHETIC_SUSPICIOUS_ROWS = [
    {
        "pid": 2188,
        "process_name": "spoolsv.exe",
        "sign_type": "PE_INJECT",
        "virtual_address": 0x1840000,
        "detail": "Module:[contoso_inject.dll]",
        "time_ms": None,
    },
    {
        "pid": 4,
        "process_name": "System",
        "sign_type": "PROC_NOLINK",
        "virtual_address": 0,
        "detail": None,
        "time_ms": None,
    },
    {
        "pid": 1192,
        "process_name": "svchost.exe",
        "sign_type": "PRIVATE_RWX",
        "virtual_address": 0x1840000,
        "detail": "p-rwx-",
        "time_ms": 1119715220000,
    },
]

_FINDEVIL_SAMPLE = """\
   #    PID Process        Type            Address          Description
=======================================================================
0000   2188 spoolsv.exe    PE_INJECT       0000000001840000 Module:[contoso_inject.dll]
0001    356 SecurityHealth PE_NOLINK       00007ffd700d0000 Module:[AppCore.dll]
0002   1192 svchost.exe    PRIVATE_RWX     0000000001840000 p-rwx-
0003   4312 svchost.exe    YR_GENERIC      00000139cfe07000 should-skip
0004      4 System         PROC_NOLINK     0000000000000000
0005    700 explorer.exe   PE_PATCHED      00007ffd723f2000 should-skip
"""


class SuspiciousExtractTests(unittest.TestCase):
    def test_allowlist_covers_v1_sign_types(self) -> None:
        self.assertEqual(assert_module_allowlisted("suspicious"), "suspicious")
        self.assertTrue(
            {
                "PE_INJECT",
                "PRIVATE_RWX",
                "PRIVATE_RX",
                "NOIMAGE_RWX",
                "NOIMAGE_RX",
                "PROC_NOLINK",
                "PE_NOLINK",
            }.issubset(SUSPICIOUS_SIGN_TYPES)
        )
        self.assertFalse(is_suspicious_sign_type("YR_GENERIC"))
        self.assertFalse(is_suspicious_sign_type("PE_PATCHED"))
        self.assertFalse(is_suspicious_sign_type("credential"))

    def test_parse_findevil_text_filters_types(self) -> None:
        rows = parse_findevil_text(_FINDEVIL_SAMPLE)
        types = {r["sign_type"] for r in rows}
        self.assertEqual(types, {"PE_INJECT", "PE_NOLINK", "PRIVATE_RWX", "PROC_NOLINK"})
        inject = next(r for r in rows if r["sign_type"] == "PE_INJECT")
        self.assertEqual(inject["pid"], 2188)
        self.assertEqual(inject["process_name"], "spoolsv.exe")
        self.assertEqual(inject["virtual_address"], 0x1840000)
        self.assertIn("contoso_inject.dll", inject["detail"] or "")

    def test_extract_from_synthetic(self) -> None:
        rows = extract_suspicious_rows(SYNTHETIC_SUSPICIOUS_ROWS)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["sign_type"], "PE_INJECT")


class SuspiciousOcsfMappingTests(unittest.TestCase):
    def test_exact_field_set_without_time(self) -> None:
        doc = suspicious_row_to_ocsf(
            SYNTHETIC_SUSPICIOUS_ROWS[0],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=42,
            image_sha256="c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e",
            os_build="2600",
        )
        self.assertTrue(REQUIRED_SUSPICIOUS_RECORD_FIELDS.issubset(doc.keys()))
        self.assertTrue(SUSPICIOUS_UNMAPPED.issubset(doc["unmapped"].keys()))
        self.assertEqual(doc["class_uid"], 2004)
        self.assertEqual(doc["category_uid"], 2)
        self.assertEqual(doc["activity_id"], 99)
        self.assertEqual(doc["type_uid"], 200499)
        self.assertEqual(doc["kind"], "suspicious")
        self.assertEqual(doc["type"], "memory")
        self.assertFalse(doc["capture_time_known"])
        self.assertIsNone(doc["time"])
        self.assertEqual(doc["process"]["pid"], 2188)
        self.assertEqual(doc["finding_info"]["analytic"]["name"], "PE_INJECT")
        self.assertEqual(doc["unmapped"]["sign_type"], "PE_INJECT")
        self.assertEqual(doc["unmapped"]["virtual_address"], "0x1840000")
        self.assertEqual(doc["case_name"], "contoso")
        self.assertEqual(doc["system_name"], "WS-01")
        blob = json.dumps(doc)
        self.assertNotIn("page_contents", blob)
        self.assertNotIn("raw_strings", blob)

    def test_time_sets_activity_create(self) -> None:
        doc = suspicious_row_to_ocsf(
            SYNTHETIC_SUSPICIOUS_ROWS[2],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=7,
            image_sha256="aa" * 32,
            os_build="2600",
        )
        self.assertTrue(doc["capture_time_known"])
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 200401)
        self.assertEqual(doc["time"], 1119715220000)
        self.assertEqual(doc["unmapped"]["sign_type"], "PRIVATE_RWX")


class MemorySuspiciousJsonlTests(TestCase):
    def test_mixed_kinds_prepare_actions(self) -> None:
        docs = [
            process_row_to_ocsf(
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
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
            network_row_to_ocsf(
                {
                    "pid": 1180,
                    "proto": "tcp",
                    "local_ip": "192.168.0.10",
                    "local_port": 139,
                    "remote_ip": "192.168.0.55",
                    "remote_port": 445,
                    "state": "ESTABLISHED",
                    "state_code": 5,
                    "time_ms": 1119715220000,
                },
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
            module_row_to_ocsf(
                {
                    "pid": 628,
                    "path": r"C:\WINDOWS\system32\ntdll.dll",
                    "name": "ntdll.dll",
                    "base": 0x7C900000,
                    "size": 708608,
                },
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
            suspicious_row_to_ocsf(
                SYNTHETIC_SUSPICIOUS_ROWS[0],
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
        ]
        data = "\n".join(json.dumps(d) for d in docs)
        actions = MemoryParser().prepare_actions(data, "contoso", "WS-01")
        self.assertEqual(len(actions), 4)
        kinds = {a["_source"]["kind"] for a in actions}
        self.assertEqual(kinds, {"process", "network", "module", "suspicious"})
        ids = {a["_id"] for a in actions}
        self.assertEqual(len(ids), 4)

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    @patch.object(MemoryParser, "process_to_elasticsearch")
    def test_parse_indexes_suspicious_records(self, mock_es, mock_run) -> None:
        mock_run.return_value = {
            "process_count": 1,
            "process_rows": [
                {
                    "pid": 4,
                    "ppid": 0,
                    "name": "System",
                    "path": None,
                    "command_line": None,
                    "user_sid": "S-1-5-18",
                    "create_time_ms": 1119715200000,
                    "exit_time_ms": None,
                }
            ],
            "network_rows": [],
            "module_rows": [],
            "suspicious_rows": SYNTHETIC_SUSPICIOUS_ROWS,
            "network_count": 0,
            "module_count": 0,
            "suspicious_count": 3,
            "indexed_records": 4,
            "image_sha256": "dd" * 32,
            "os_build": "2600",
            "engine": "memprocfs",
            "engine_version": "5.19.5",
        }
        mock_es.return_value = (True, {"total_records": 4, "failed_records": 0})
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
        self.assertEqual(result.parsed_data["total_records"], 4)
        probe = result.parsed_data["memory_probe"]
        self.assertEqual(probe["suspicious_count"], 3)
        data_arg = mock_es.call_args.args[0]
        lines = [json.loads(line) for line in data_arg.splitlines() if line.strip()]
        kinds = {d["kind"] for d in lines}
        self.assertIn("suspicious", kinds)
        self.assertGreater(sum(1 for d in lines if d["kind"] == "suspicious"), 0)
        inject = next(
            d
            for d in lines
            if d["kind"] == "suspicious" and d["unmapped"]["sign_type"] == "PE_INJECT"
        )
        self.assertEqual(inject["process"]["pid"], 2188)
        self.assertEqual(inject["class_uid"], 2004)
        blob = data_arg
        self.assertNotIn("page_contents", blob)
        self.assertNotIn("raw_strings", blob)
