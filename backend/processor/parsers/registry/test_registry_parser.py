"""Tests for registry parser truncated-hive handling and scanner pattern."""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from yarp import Registry
from yarp.RegistryRecords import ParseException

from processor.parsers.registry.registry import RegistryParser, _TruncatedOrphanKey
from processor.parsers.registry.registry_recovery import is_registry_hive_file


class RegistryScannerPatternTest(unittest.TestCase):
    """registry.yaml should match hive basenames only (not logs or suffix false positives)."""

    @classmethod
    def setUpClass(cls) -> None:
        yaml_path = Path(__file__).resolve().parent / "registry.yaml"
        import yaml

        cls.scanner_config = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        cls.pattern = re.compile(cls.scanner_config["pattern"])

    def _matches(self, filename: str) -> bool:
        return bool(self.pattern.search(filename))

    def test_primary_hives_match(self) -> None:
        for name in (
            "SYSTEM",
            "SOFTWARE",
            "NTUSER.DAT",
            "UsrClass.dat",
            "usrclass.dat",
            "SAM",
            "Amcache.hve",
        ):
            with self.subTest(name=name):
                self.assertTrue(self._matches(name), msg=name)

    def test_userclass_typo_does_not_match(self) -> None:
        self.assertFalse(self._matches("userclass.dat"))

    def test_transaction_logs_do_not_match(self) -> None:
        for name in ("NTUSER.DAT.log1", "SAM.log2", "SOFTWARE.LOG1"):
            with self.subTest(name=name):
                self.assertFalse(self._matches(name), msg=name)

    def test_analyze_system_false_positive_blocked(self) -> None:
        self.assertFalse(self._matches("AnalyzeSystem"))


class RegistryTruncatedHiveTest(unittest.TestCase):
    """process_truncated_hive uses scan(), not get_key()."""

    def test_process_truncated_hive_uses_scan(self) -> None:
        class FakeKey:
            pass

        class FakeValue:
            pass

        parser = RegistryParser()
        mock_key = FakeKey()
        mock_value = FakeValue()

        truncated_hive = MagicMock()
        truncated_hive.scan.return_value = [mock_key, mock_value]

        with (
            patch.object(Registry, "RegistryKey", FakeKey),
            patch.object(Registry, "RegistryValue", FakeValue),
            patch.object(parser, "print_key") as print_key,
            patch.object(parser, "print_value") as print_value,
        ):
            parser.process_truncated_hive(truncated_hive)

        truncated_hive.scan.assert_called_once()
        print_key.assert_called_once_with(mock_key)
        print_value.assert_called_once_with(mock_value, unittest.mock.ANY)
        self.assertIsInstance(print_value.call_args[0][1], _TruncatedOrphanKey)

    def test_process_truncated_hive_does_not_call_get_key(self) -> None:
        parser = RegistryParser()
        truncated_hive = MagicMock()
        truncated_hive.scan.return_value = []
        truncated_hive.get_key = MagicMock()

        parser.process_truncated_hive(truncated_hive)

        truncated_hive.get_key.assert_not_called()

    def test_print_key_recursive_skips_corrupt_subkey_branch(self) -> None:
        parser = RegistryParser()
        good_subkey = MagicMock()
        root = MagicMock()

        def subkeys_side_effect():
            yield good_subkey

        root.subkeys.side_effect = subkeys_side_effect
        good_subkey.subkeys.side_effect = ParseException("Invalid signature: b'\\x01\\x00'")

        with patch.object(parser, "print_key") as print_key:
            parser.print_key_recursive(root)

        self.assertEqual(print_key.call_count, 2)

    def test_process_open_hive_falls_back_to_truncated_on_walk_failure(self) -> None:
        parser = RegistryParser()
        hive = MagicMock()
        hive.walk_everywhere.side_effect = ParseException("Invalid signature: b'\\x01\\x00'")

        with patch.object(parser, "_fallback_truncated_hive") as fallback:
            parser._process_open_hive(hive, is_truncated=False, recovered=False)

        fallback.assert_called_once_with(hive, recovered=False)

    def test_supplemental_filter_drops_duplicate_signatures(self) -> None:
        parser = RegistryParser()
        parser.gretl = [
            {
                "type": "key",
                "key_path": "\\ROOT\\Existing",
                "value_name": "",
                "is_deleted": False,
            },
            {
                "type": "value",
                "key_path": "\\ROOT\\New",
                "value_name": "Name",
                "is_deleted": False,
            },
        ]
        existing = {("key", "\\ROOT\\Existing", "", False)}
        filtered = parser._filter_supplemental_records(existing)
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["key_path"], "\\ROOT\\New")


class RegistryHiveGuardTest(unittest.TestCase):
    def test_rejects_non_regf_header(self) -> None:
        import tempfile

        parser = RegistryParser()
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"\xff\xfe<\x00not a hive")
            tmp_path = Path(tmp.name)

        try:
            self.assertFalse(is_registry_hive_file(tmp_path))
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_non_regf_parse_completes_with_zero_records(self) -> None:
        import tempfile

        parser = RegistryParser()
        with tempfile.NamedTemporaryFile(delete=False, suffix=".DAT") as tmp:
            tmp.write(b"\x01\x00not a hive")
            tmp_path = Path(tmp.name)

        try:
            with patch.object(parser, "process_to_elasticsearch", return_value=(True, {})):
                result = parser.parse(tmp_path, Path("/tmp/out.json"))
            self.assertTrue(result.success)
            self.assertEqual(result.parsed_data.get("total_records"), 0)
        finally:
            tmp_path.unlink(missing_ok=True)

    def test_empty_regf_hive_completes_with_zero_records(self) -> None:
        import tempfile

        parser = RegistryParser()
        with tempfile.TemporaryDirectory() as tmpdir:
            hive_path = Path(tmpdir) / "media" / "case1" / "host1" / "SECURITY"
            hive_path.parent.mkdir(parents=True)
            hive_path.write_bytes(b"regf" + b"\x00" * 512)

            hive = MagicMock()
            with (
                patch("processor.parsers.registry.registry.open_hive_with_recovery") as open_hive,
                patch.object(parser, "_process_open_hive", side_effect=lambda *a, **k: None),
            ):
                open_hive.return_value.__enter__.return_value = (hive, False, False)
                result = parser.parse(hive_path, Path("/tmp/out.json"))

            self.assertTrue(result.success)
            self.assertIsNone(result.error)
            self.assertEqual(result.parsed_data.get("total_records"), 0)
            self.assertTrue(result.parsed_data.get("empty_hive"))


if __name__ == "__main__":
    unittest.main()
