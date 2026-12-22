"""Memory network and module OCSF mapping and JSONL indexing (#519)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase

from processor.memory_engine.module_extract import extract_module_rows
from processor.memory_engine.network_extract import extract_network_rows, tcp_state_name
from processor.parsers.memory.memory2es import MemoryParser
from processor.parsers.memory.module_ocsf import (
    REQUIRED_MODULE_RECORD_FIELDS,
    REQUIRED_UNMAPPED_FIELDS as MODULE_UNMAPPED,
    module_row_to_ocsf,
)
from processor.parsers.memory.network_ocsf import (
    REQUIRED_NETWORK_RECORD_FIELDS,
    REQUIRED_UNMAPPED_FIELDS as NETWORK_UNMAPPED,
    network_row_to_ocsf,
)
from processor.parsers.memory.process_ocsf import process_row_to_ocsf


SYNTHETIC_NETWORK_ROWS = [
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
    {
        "pid": 4,
        "proto": "tcp",
        "local_ip": "0.0.0.0",
        "local_port": 135,
        "remote_ip": "0.0.0.0",
        "remote_port": 0,
        "state": "LISTEN",
        "state_code": 2,
        "time_ms": None,
    },
]

SYNTHETIC_MODULE_ROWS = [
    {
        "pid": 628,
        "path": r"C:\WINDOWS\system32\ntdll.dll",
        "name": "ntdll.dll",
        "base": 0x7C900000,
        "size": 708608,
    },
    {
        "pid": 628,
        "path": r"C:\WINDOWS\system32\lsass.exe",
        "name": "lsass.exe",
        "base": 0x01000000,
        "size": 13312,
        "load_time_ms": 1119715210000,
    },
]

SYNTHETIC_PROCESS_FOR_MODULES = [
    {
        "pid": 628,
        "modules": [
            {
                "name": "ntdll.dll",
                "fullname": r"C:\WINDOWS\system32\ntdll.dll",
                "base": 0x7C900000,
                "image_size": 708608,
            },
            {
                "name": "lsass.exe",
                "path": r"C:\WINDOWS\system32\lsass.exe",
                "base": 0x01000000,
                "size": 13312,
            },
        ],
    }
]


class NetworkExtractTests(unittest.TestCase):
    def test_extract_from_memprocfs_dicts(self) -> None:
        entries = [
            {
                "pid": 1180,
                "state": 5,
                "src-ip": "192.168.0.10",
                "src-port": 139,
                "dst-ip": "192.168.0.55",
                "dst-port": 445,
                "time": 127620048200000000,
            },
            {
                "pid": 4,
                "state": 2,
                "src-ip": "0.0.0.0",
                "src-port": 135,
                "dst-ip": "0.0.0.0",
                "dst-port": 0,
                "time": 0,
            },
        ]
        rows = extract_network_rows(entries)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["proto"], "tcp")
        self.assertEqual(rows[0]["state"], "ESTABLISHED")
        self.assertEqual(rows[0]["local_port"], 139)
        self.assertEqual(rows[1]["state"], "LISTEN")
        self.assertIsNone(rows[1]["time_ms"])

    def test_tcp_state_name(self) -> None:
        self.assertEqual(tcp_state_name(5), "ESTABLISHED")
        self.assertEqual(tcp_state_name(2), "LISTEN")


class ModuleExtractTests(unittest.TestCase):
    def test_extract_from_synthetic_processes(self) -> None:
        rows = extract_module_rows(SYNTHETIC_PROCESS_FOR_MODULES)
        self.assertEqual(len(rows), 2)
        paths = {r["path"] for r in rows}
        self.assertIn(r"C:\WINDOWS\system32\ntdll.dll", paths)
        self.assertEqual(rows[0]["pid"], 628)
        self.assertEqual(rows[0]["base"], 0x7C900000)
        self.assertEqual(rows[0]["size"], 708608)

    def test_rejects_non_allowlisted_kind(self) -> None:
        from processor.memory_engine.allowlist import assert_module_allowlisted

        with self.assertRaises(ValueError):
            assert_module_allowlisted("credential")


class NetworkOcsfMappingTests(unittest.TestCase):
    def test_exact_field_set_established(self) -> None:
        doc = network_row_to_ocsf(
            SYNTHETIC_NETWORK_ROWS[0],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=42,
            image_sha256="c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e",
            os_build="2600",
        )
        self.assertTrue(REQUIRED_NETWORK_RECORD_FIELDS.issubset(doc.keys()))
        self.assertTrue(NETWORK_UNMAPPED.issubset(doc["unmapped"].keys()))
        self.assertEqual(doc["class_uid"], 4001)
        self.assertEqual(doc["category_uid"], 4)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 400101)
        self.assertEqual(doc["kind"], "network")
        self.assertEqual(doc["type"], "memory")
        self.assertTrue(doc["capture_time_known"])
        self.assertEqual(doc["process"]["pid"], 1180)
        self.assertEqual(doc["src_endpoint"]["ip"], "192.168.0.10")
        self.assertEqual(doc["src_endpoint"]["port"], 139)
        self.assertEqual(doc["dst_endpoint"]["ip"], "192.168.0.55")
        self.assertEqual(doc["dst_endpoint"]["port"], 445)
        self.assertEqual(doc["connection_info"]["protocol_name"], "tcp")
        self.assertEqual(doc["connection_info"]["protocol_num"], 6)
        self.assertEqual(doc["unmapped"]["state"], "ESTABLISHED")
        self.assertEqual(doc["case_name"], "contoso")
        self.assertEqual(doc["system_name"], "WS-01")
        blob = json.dumps(doc)
        self.assertNotIn("page_contents", blob)
        self.assertNotIn("raw_strings", blob)

    def test_listen_without_time(self) -> None:
        doc = network_row_to_ocsf(
            SYNTHETIC_NETWORK_ROWS[1],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=7,
            image_sha256="aa" * 32,
            os_build=None,
        )
        self.assertFalse(doc["capture_time_known"])
        self.assertIsNone(doc["time"])
        self.assertEqual(doc["activity_id"], 7)
        self.assertEqual(doc["type_uid"], 400107)
        self.assertEqual(doc["unmapped"]["state"], "LISTEN")


class ModuleOcsfMappingTests(unittest.TestCase):
    def test_exact_field_set_without_load_time(self) -> None:
        doc = module_row_to_ocsf(
            SYNTHETIC_MODULE_ROWS[0],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=42,
            image_sha256="c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e",
            os_build="2600",
        )
        self.assertTrue(REQUIRED_MODULE_RECORD_FIELDS.issubset(doc.keys()))
        self.assertTrue(MODULE_UNMAPPED.issubset(doc["unmapped"].keys()))
        self.assertEqual(doc["class_uid"], 1005)
        self.assertEqual(doc["activity_id"], 99)
        self.assertEqual(doc["type_uid"], 100599)
        self.assertEqual(doc["kind"], "module")
        self.assertFalse(doc["capture_time_known"])
        self.assertIsNone(doc["time"])
        self.assertEqual(doc["process"]["pid"], 628)
        self.assertEqual(doc["actor"]["process"]["pid"], 628)
        self.assertEqual(doc["module"]["base_address"], "0x7c900000")
        self.assertEqual(doc["module"]["file"]["path"], r"C:\WINDOWS\system32\ntdll.dll")
        self.assertEqual(doc["module"]["file"]["size"], 708608)
        self.assertEqual(doc["unmapped"]["base"], 0x7C900000)
        self.assertEqual(doc["unmapped"]["size"], 708608)
        blob = json.dumps(doc)
        self.assertNotIn("page_contents", blob)
        self.assertNotIn("raw_strings", blob)

    def test_load_time_sets_activity_load(self) -> None:
        doc = module_row_to_ocsf(
            SYNTHETIC_MODULE_ROWS[1],
            case_name="contoso",
            system_name="WS-01",
            processed_file_id=7,
            image_sha256="bb" * 32,
            os_build="2600",
        )
        self.assertTrue(doc["capture_time_known"])
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["type_uid"], 100501)
        self.assertEqual(doc["time"], 1119715210000)


class MemoryNetworkModuleJsonlTests(TestCase):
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
                SYNTHETIC_NETWORK_ROWS[0],
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
            module_row_to_ocsf(
                SYNTHETIC_MODULE_ROWS[0],
                case_name="contoso",
                system_name="WS-01",
                processed_file_id=99,
                image_sha256="cc" * 32,
                os_build="2600",
            ),
        ]
        data = "\n".join(json.dumps(d) for d in docs)
        actions = MemoryParser().prepare_actions(data, "contoso", "WS-01")
        self.assertEqual(len(actions), 3)
        kinds = {a["_source"]["kind"] for a in actions}
        self.assertEqual(kinds, {"process", "network", "module"})
        ids = {a["_id"] for a in actions}
        self.assertEqual(len(ids), 3)

    @patch("processor.parsers.memory.memory2es.run_with_rlimit_subprocess")
    @patch.object(MemoryParser, "process_to_elasticsearch")
    def test_parse_indexes_network_and_module_records(self, mock_es, mock_run) -> None:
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
            "network_rows": SYNTHETIC_NETWORK_ROWS,
            "module_rows": SYNTHETIC_MODULE_ROWS,
            "network_count": 2,
            "module_count": 2,
            "indexed_records": 5,
            "image_sha256": "dd" * 32,
            "os_build": "2600",
            "engine": "memprocfs",
            "engine_version": "5.19.5",
        }
        mock_es.return_value = (True, {"total_records": 5, "failed_records": 0})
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
        self.assertEqual(result.parsed_data["total_records"], 5)
        probe = result.parsed_data["memory_probe"]
        self.assertEqual(probe["network_count"], 2)
        self.assertEqual(probe["module_count"], 2)
        data_arg = mock_es.call_args.args[0]
        lines = [json.loads(line) for line in data_arg.splitlines() if line.strip()]
        kinds = {d["kind"] for d in lines}
        self.assertEqual(kinds, {"process", "network", "module"})
        self.assertGreater(sum(1 for d in lines if d["kind"] == "network"), 0)
        self.assertGreater(sum(1 for d in lines if d["kind"] == "module"), 0)
        network = next(d for d in lines if d["kind"] == "network" and d["unmapped"]["state"] == "ESTABLISHED")
        self.assertEqual(network["connection_info"]["protocol_name"], "tcp")
        module = next(d for d in lines if d["kind"] == "module" and d["module"]["name"] == "ntdll.dll")
        self.assertEqual(module["module"]["file"]["size"], 708608)
