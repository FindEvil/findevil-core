"""Memory routing golden tests (#517 AC1)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from django.test import override_settings

from processor.file_type_detector import route_file
from processor.memory.constants import MEMORY_PARSER_NAME
from processor.scanner_discovery import discover_scannable_artifacts

GOLDEN_DIR = Path(__file__).resolve().parent / "testdata" / "routing_golden"
FLOOR = 256 * 1024 * 1024


class MemoryRoutingGoldenTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
        cls._files = {
            "small_crash.dmp": GOLDEN_DIR / "memory_small_crash.dmp",
            "large_crash.bin": GOLDEN_DIR / "memory_large_crash_renamed.bin",
            "hiberfil.sys": GOLDEN_DIR / "memory_hiberfil.sys",
            "pagefile.sys": GOLDEN_DIR / "memory_pagefile.sys",
            "swapfile.sys": GOLDEN_DIR / "memory_swapfile.sys",
            "disk.img": GOLDEN_DIR / "memory_disk.img",
            "tiny.bin": GOLDEN_DIR / "memory_tiny.bin",
        }
        cls._files["small_crash.dmp"].write_bytes(b"PAGEDUMP" + b"\x00" * 512)
        cls._files["large_crash.bin"].write_bytes(b"PAGEDU64" + b"\x00" * 1024)
        cls._files["hiberfil.sys"].write_bytes(b"\x00" * 64)
        cls._files["pagefile.sys"].write_bytes(b"\x00" * 64)
        cls._files["swapfile.sys"].write_bytes(b"\x00" * 64)
        cls._files["disk.img"].write_bytes(b"\x00" * 64)
        cls._files["tiny.bin"].write_bytes(b"\x00" * 64)

    def test_excluded_and_small_not_routed(self) -> None:
        over_floor = FLOOR + 1024
        cases = [
            ("small_crash.dmp", 1024, None),
            ("hiberfil.sys", over_floor, None),
            ("pagefile.sys", over_floor, None),
            ("swapfile.sys", over_floor, None),
            ("disk.img", over_floor, None),
            ("tiny.bin", over_floor, None),
        ]
        for key, size, expected in cases:
            path = self._files[key]
            decision = route_file(str(path), size_bytes=size)
            self.assertEqual(decision.chosen_parser, expected, msg=key)

    def test_renamed_crash_over_floor_routes(self) -> None:
        path = self._files["large_crash.bin"]
        decision = route_file(str(path), size_bytes=FLOOR + 4096)
        self.assertEqual(decision.chosen_parser, MEMORY_PARSER_NAME)
        self.assertEqual(decision.method, "signature")

    def test_raw_extension_over_floor_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "capture.raw"
            shutil.copyfile(self._files["large_crash.bin"], dest)
            decision = route_file(str(dest), size_bytes=FLOOR + 1)
            self.assertEqual(decision.chosen_parser, MEMORY_PARSER_NAME)

    @override_settings(MEMORY_IMAGE_MIN_BYTES=FLOOR)
    def test_floor_honored_for_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "small.raw"
            dest.write_bytes(b"\x00" * 1024)
            decision = route_file(str(dest), size_bytes=1024)
            self.assertIsNone(decision.chosen_parser)


class MemoryDiscoveryRoutingTests(unittest.TestCase):
    @override_settings(MEMORY_IMAGE_MIN_BYTES=FLOOR)
    def test_small_crash_dump_not_discovered_as_memory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "minidump.dmp"
            path.write_bytes(b"PAGEDUMP" + b"\x00" * 512)
            matches = discover_scannable_artifacts(tmp)
            memory_matches = [
                m
                for m in matches
                if (m.get("parser_info") or {}).get("parser") == MEMORY_PARSER_NAME
            ]
            self.assertEqual(memory_matches, [])


if __name__ == "__main__":
    unittest.main()
