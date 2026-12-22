"""Unit tests for forensic scanner filename patterns (Glimmer / Win7 coverage)."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import yaml


def _load_pattern(yaml_rel: str) -> re.Pattern[str]:
    root = Path(__file__).resolve().parent
    config = yaml.safe_load((root / "parsers" / yaml_rel).read_text(encoding="utf-8"))
    return re.compile(config["pattern"])


class RegistryScannerUsrClassPatternTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pattern = _load_pattern("registry/registry.yaml")

    def test_usrclass_variants_match(self) -> None:
        for name in ("UsrClass.dat", "usrclass.dat", "USRCLASS.DAT", "UsrClass.DAT"):
            with self.subTest(name=name):
                self.assertTrue(self.pattern.search(name), msg=name)

    def test_typo_userclass_does_not_match(self) -> None:
        self.assertFalse(self.pattern.search("userclass.dat"))
        self.assertFalse(self.pattern.search("UserClass.dat"))


class ShellbagsScannerCaseInsensitiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pattern = _load_pattern("shellitems/shellbags/shellbags.yaml")

    def test_ntuser_case_variants_match(self) -> None:
        for name in ("NTUSER.DAT", "ntuser.dat", "NtUser.Dat", "NTUSER.dat"):
            with self.subTest(name=name):
                self.assertTrue(self.pattern.search(name), msg=name)

    def test_usrclass_case_variants_match(self) -> None:
        for name in ("UsrClass.dat", "usrclass.dat", "USRCLASS.DAT"):
            with self.subTest(name=name):
                self.assertTrue(self.pattern.search(name), msg=name)


class LogFileScannerCollectorVariantsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pattern = _load_pattern("logfile/logfile.yaml")

    def test_collector_variants_match(self) -> None:
        for name in ("$LogFile", "$LogFile_", "LogFile", "$logfile_", "$LOGFILE"):
            with self.subTest(name=name):
                self.assertTrue(self.pattern.search(name), msg=name)

    def test_unrelated_names_do_not_match(self) -> None:
        for name in ("$MFT", "logfile.txt", "NotLogFile"):
            with self.subTest(name=name):
                self.assertFalse(self.pattern.search(name), msg=name)


class UsnJrnlScannerCollectorVariantsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pattern = _load_pattern("usnjrnl/usnjrnl.yaml")

    def test_collector_variants_match(self) -> None:
        for name in (
            "$J",
            "$UsnJrnl_$J",
            "$UsnJrnl:$J",
            "$UsnJrnl%3A$J",
            "$usnjrnl_$j",
            "$USNJRNL_$J",
        ):
            with self.subTest(name=name):
                self.assertTrue(self.pattern.search(name), msg=name)

    def test_unrelated_names_do_not_match(self) -> None:
        for name in ("$MFT", "$UsnJrnl", "UsnJrnl_$J", "$UsnJrnl_"):
            with self.subTest(name=name):
                self.assertFalse(self.pattern.search(name), msg=name)


class RegistryTransactionLogDiscoveryTest(unittest.TestCase):
    def test_discovers_mixed_case_log_siblings(self) -> None:
        from processor.parsers.registry.registry_recovery import discover_transaction_logs

        with tempfile.TemporaryDirectory() as tmp:
            hive_dir = Path(tmp)
            hive = hive_dir / "ntuser.dat"
            hive.write_bytes(b"regf")
            (hive_dir / "NTUSER.DAT.LOG1").write_bytes(b"log1")
            (hive_dir / "NtUser.Dat.Log2").write_bytes(b"log2")
            (hive_dir / "ntuser.dat.LOG").write_bytes(b"log")

            found = discover_transaction_logs(hive)
            self.assertIsNotNone(found.log_path)
            self.assertIsNotNone(found.log1_path)
            self.assertIsNotNone(found.log2_path)
            self.assertTrue(found.log_path.endswith("ntuser.dat.LOG"))
            self.assertTrue(found.log1_path.endswith("NTUSER.DAT.LOG1"))
            self.assertTrue(found.log2_path.endswith("NtUser.Dat.Log2"))

    def test_missing_siblings_return_none(self) -> None:
        from processor.parsers.registry.registry_recovery import discover_transaction_logs

        with tempfile.TemporaryDirectory() as tmp:
            hive = Path(tmp) / "SOFTWARE"
            hive.write_bytes(b"regf")
            found = discover_transaction_logs(hive)
            self.assertIsNone(found.log_path)
            self.assertIsNone(found.log1_path)
            self.assertIsNone(found.log2_path)


class RegistryHiveGroupingUsrClassTest(unittest.TestCase):
    def test_usrclass_is_groupable_hive(self) -> None:
        from processor.registry_hive_grouping import group_registry_discoveries

        discovered = [
            {
                "scanner": "registry",
                "parser_info": {"parser": "registry"},
                "remote_path": "Content/C/Users/alice/UsrClass.dat",
                "full_path": "/data/raw/Content/C/Users/alice/UsrClass.dat",
            }
        ]
        groups = group_registry_discoveries(discovered)
        self.assertIn("USRCLASS.DAT", groups)
        self.assertIsNotNone(groups["USRCLASS.DAT"].primary)


if __name__ == "__main__":
    unittest.main()
