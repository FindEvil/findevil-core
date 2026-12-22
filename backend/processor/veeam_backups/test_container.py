"""Unit tests for Veeam container open, pre-checks, and disk discovery (#523)."""

from __future__ import annotations

import subprocess
import sys
import unittest
from io import BytesIO
from pathlib import Path
from unittest import mock

from dissect.archive.c_vbk import c_vbk

from processor.veeam_backups.container import open_veeam_backup
from processor.veeam_backups.detection import parse_storage_header
from processor.veeam_backups.disk_discovery import InnerDiskKind, _classify_disk_header
from processor.veeam_backups.errors import (
    ERROR_CORRUPT,
    ERROR_ENCRYPTED,
    ERROR_INCREMENT_OR_PATCH,
    ERROR_INNER_DISK_UNSUPPORTED,
    ERROR_MULTI_MACHINE,
    ERROR_UNKNOWN_FORMAT_VERSION,
    ERROR_UNSUPPORTED_COMPRESSION,
    VeeamBackupError,
)
from processor.veeam_backups.prechecks import run_ordered_prechecks

REPO_ROOT = Path(__file__).resolve().parents[3]
FETCH_SCRIPT = REPO_ROOT / "scripts" / "veeam-backups" / "fetch_samples.py"
CACHE = REPO_ROOT / ".cache" / "veeam-backups"


def _sample_path(sample_id: str) -> Path:
    return CACHE / sample_id / f"{sample_id}.vbk"


def _ensure_samples() -> bool:
    if _sample_path("test13").is_file():
        return True
    if not FETCH_SCRIPT.is_file():
        return False
    subprocess.run([sys.executable, str(FETCH_SCRIPT)], check=True, cwd=REPO_ROOT)
    return _sample_path("test13").is_file()


def _synthetic_storage_header(version: int) -> bytes:
    h = c_vbk.StorageHeader()
    h.FormatVersion = version
    h.Initialized = 1
    h.DigestTypeLength = 3
    h.DigestType = b"md5" + b"\x00" * 248
    h.SnapshotSlotFormat = 6
    h.StandardBlockSize = 1048576
    return bytes(h)


class VeeamDetectionSyntheticHeaderTest(unittest.TestCase):
    def test_parse_allowed_versions(self) -> None:
        for version in (9, 13):
            info = parse_storage_header(_synthetic_storage_header(version))
            assert info is not None
            self.assertEqual(info.format_version, version)

    def test_unknown_version_parsed_but_not_routed(self) -> None:
        info = parse_storage_header(_synthetic_storage_header(7))
        assert info is not None
        self.assertEqual(info.format_version, 7)
        from processor.veeam_backups.detection import storage_header_looks_like_vbk

        self.assertFalse(storage_header_looks_like_vbk(_synthetic_storage_header(7)))


class VeeamOpenErrorMappingTest(unittest.TestCase):
    def test_increment_extension_refused(self) -> None:
        fh = BytesIO(_synthetic_storage_header(13) + b"\x00" * 8192)
        with self.assertRaises(VeeamBackupError) as ctx:
            open_veeam_backup(fh, file_name="chain.vib")
        self.assertEqual(ctx.exception.code, ERROR_INCREMENT_OR_PATCH)

    def test_unknown_format_version_on_open(self) -> None:
        fh = BytesIO(_synthetic_storage_header(7) + b"\x00" * 8192)
        with self.assertRaises(VeeamBackupError) as ctx:
            open_veeam_backup(fh, file_name="backup.vbk")
        self.assertEqual(ctx.exception.code, ERROR_UNKNOWN_FORMAT_VERSION)

    def test_truncated_header_is_corrupt(self) -> None:
        fh = BytesIO(b"\x09\x00\x00\x00")
        with self.assertRaises(VeeamBackupError) as ctx:
            open_veeam_backup(fh, file_name="backup.vbk")
        self.assertEqual(ctx.exception.code, ERROR_CORRUPT)

    def test_ordered_precheck_encryption_before_directory_walk(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        vbk.root.iterdir.side_effect = AssertionError("directory walk before encryption")
        with mock.patch(
            "processor.veeam_backups.prechecks.count_encrypted_banks",
            return_value=1,
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_ENCRYPTED)

    def test_ordered_precheck_zero_machine_folders(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                return_value=(1, ()),
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._machine_folders",
                return_value=0,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_MULTI_MACHINE)
            self.assertEqual(ctx.exception.machine_folder_count, 0)

    def test_ordered_precheck_increment_items(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                return_value=(1, ()),
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=2,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_INCREMENT_OR_PATCH)

    def test_ordered_precheck_multi_machine(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                return_value=(1, ()),
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._machine_folders",
                return_value=2,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_MULTI_MACHINE)
            self.assertEqual(ctx.exception.machine_folder_count, 2)

    def test_ordered_precheck_unsupported_compression(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._machine_folders",
                return_value=1,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                return_value=(1, (3,)),
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_UNSUPPORTED_COMPRESSION)
            self.assertEqual(ctx.exception.compression_type_id, 3)

    def test_increment_failure_reported_before_unsupported_compression(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        compression_probe_calls: list[int] = []

        def _compression_probe(_vbk: mock.Mock) -> tuple[int, tuple[int, ...]]:
            compression_probe_calls.append(1)
            return (1, (3,))

        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=1,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                side_effect=_compression_probe,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_INCREMENT_OR_PATCH)
        self.assertEqual(compression_probe_calls, [])

    def test_multi_machine_failure_reported_before_unsupported_compression(self) -> None:
        vbk = mock.Mock()
        vbk.format_version = 13
        compression_probe_calls: list[int] = []

        def _compression_probe(_vbk: mock.Mock) -> tuple[int, tuple[int, ...]]:
            compression_probe_calls.append(1)
            return (1, (3,))

        with (
            mock.patch(
                "processor.veeam_backups.prechecks.count_encrypted_banks",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._count_increment_patch",
                return_value=0,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._machine_folders",
                return_value=2,
            ),
            mock.patch(
                "processor.veeam_backups.prechecks._compression_scan",
                side_effect=_compression_probe,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                run_ordered_prechecks(vbk)
            self.assertEqual(ctx.exception.code, ERROR_MULTI_MACHINE)
        self.assertEqual(compression_probe_calls, [])


class VeeamInnerDiskUnsupportedTest(unittest.TestCase):
    def test_unsupported_inner_file_raises_distinct_code(self) -> None:
        from processor.veeam_backups.disk_discovery import discover_inner_disks

        child = mock.Mock()
        child.is_file.return_value = True
        child.size = 4096
        stream = BytesIO(b"not-a-disk-image" + b"\x00" * 496)
        child.open.return_value = stream
        machine = mock.Mock()
        machine.is_dir.return_value = True
        machine.iterdir.return_value = [child]

        result = discover_inner_disks(machine)
        self.assertEqual(result.unsupported_inner_file_count, 1)
        self.assertEqual(len(result.supported), 0)

        vbk = mock.Mock()
        vbk.format_version = 13
        vbk.root.iterdir.return_value = iter([machine])
        with (
            mock.patch(
                "processor.veeam_backups.container.run_ordered_prechecks",
                return_value=mock.Mock(machine_folder_count=1),
            ),
            mock.patch(
                "processor.veeam_backups.container._open_vbk_stream",
                return_value=vbk,
            ),
        ):
            with self.assertRaises(VeeamBackupError) as ctx:
                open_veeam_backup(BytesIO(b"\x00" * 8192), file_name="x.vbk", verify=False)
            self.assertEqual(ctx.exception.code, ERROR_INNER_DISK_UNSUPPORTED)


class VeeamDiskDiscoveryHeaderTest(unittest.TestCase):
    def test_classify_raw_gpt_disk(self) -> None:
        sector = bytearray(512)
        sector[450] = 0xEE
        sector[510:512] = b"\x55\xaa"
        self.assertEqual(_classify_disk_header(bytes(sector)), InnerDiskKind.RAW)

    def test_classify_ext_superblock_as_raw(self) -> None:
        blob = bytearray(2048)
        blob[1080:1082] = b"\x53\xef"
        self.assertEqual(_classify_disk_header(bytes(blob)), InnerDiskKind.RAW)

    def test_classify_vhdx_and_vmdk(self) -> None:
        self.assertEqual(_classify_disk_header(b"vhdxfile\x00"), InnerDiskKind.VHDX)
        self.assertEqual(_classify_disk_header(b"KDMV" + b"\x00" * 8), InnerDiskKind.VMDK)


@unittest.skipUnless(FETCH_SCRIPT.is_file(), "fetch script missing")
class VeeamTest13IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _ensure_samples():
            raise unittest.SkipTest("public VBK samples not available")

    def test_test13_one_machine_one_raw_disk(self) -> None:
        path = _sample_path("test13")
        with path.open("rb") as fh:
            result = open_veeam_backup(fh, file_name="public13.vbk", verify=True)
        self.assertEqual(result.format_version, 13)
        self.assertEqual(result.precheck.machine_folder_count, 1)
        self.assertEqual(len(result.disks), 1)
        self.assertEqual(result.disks[0].kind, InnerDiskKind.RAW)
        self.assertGreater(result.disks[0].size, 1_000_000)
        header = result.disks[0].stream.read(512)
        self.assertEqual(header[450], 0xEE)
        self.assertEqual(header[510:512], b"\x55\xaa")

    def test_open_truncated_real_file_fails_corrupt(self) -> None:
        path = _sample_path("test13")
        data = path.read_bytes()[:4096]
        fh = BytesIO(data)
        with self.assertRaises(VeeamBackupError) as ctx:
            open_veeam_backup(fh, file_name="trunc.vbk", verify=True)
        self.assertEqual(ctx.exception.code, ERROR_CORRUPT)
