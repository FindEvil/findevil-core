"""Tests for partition detection (#510).

Public samples (MBR + bare NTFS) from ``scripts/disk-images/fetch_samples.py``.
GPT is synthetic (no public GPT sample in the manifest). BitLocker / corrupt
headers are tiny fixtures under ``testdata/routing_golden``. No client data.
"""

from __future__ import annotations

import io
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from processor.disk_images import (
    BitLockerVolumeError,
    CorruptPartitionTableError,
    list_partitions,
    open_raw,
)
from processor.disk_images.partitions import (
    SECTOR,
    build_corrupt_gpt_header_image,
    build_synthetic_bare_ntfs_image,
    build_synthetic_bitlocker_boot_sector,
    build_synthetic_gpt_image,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"
GOLDEN = REPO_ROOT / "backend" / "processor" / "testdata" / "routing_golden"

PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"
SYNTH_RAW = CACHE / "synthetic-tiny-ntfs" / "synthetic.raw"

# Manifest notes: MBR type 0x07 at LBA 128 (65536 bytes).
PUBLIC_NTFS_OFFSET = 65536
PUBLIC_NTFS_SECTORS = 518144


def _ensure_public_raw() -> Path:
    if PUBLIC_RAW.is_file():
        return PUBLIC_RAW
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest(f"missing fetch script {FETCH_SCRIPT}")
    subprocess.run(
        [
            sys.executable,
            str(FETCH_SCRIPT),
            "--cache-dir",
            str(CACHE),
            "--skip-derive",
        ],
        check=True,
        cwd=str(REPO_ROOT),
    )
    if not PUBLIC_RAW.is_file():
        raise unittest.SkipTest(f"public raw sample missing at {PUBLIC_RAW}")
    return PUBLIC_RAW


@unittest.skipUnless(MANIFEST.is_file(), "disk-image sample manifest missing")
class PartitionDetectionTest(unittest.TestCase):
    def test_mbr_public_sample_path(self) -> None:
        path = _ensure_public_raw()
        table = list_partitions(path)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(len(table.partitions), 1)
        part = table.partitions[0]
        self.assertEqual(part.index, 0)
        self.assertEqual(part.offset, PUBLIC_NTFS_OFFSET)
        self.assertEqual(part.size, PUBLIC_NTFS_SECTORS * SECTOR)
        self.assertEqual(part.filesystem, "ntfs")
        self.assertTrue(part.processable)
        self.assertEqual(part.type_id, "0x07")
        self.assertIsNone(part.note)

    def test_mbr_stream_input(self) -> None:
        path = _ensure_public_raw()
        # Stream-input addendum: feed media as an open seekable stream.
        with path.open("rb") as fh:
            table = list_partitions(fh)
        self.assertEqual(table.scheme, "mbr")
        self.assertEqual(table.partitions[0].offset, PUBLIC_NTFS_OFFSET)
        self.assertTrue(table.partitions[0].processable)

        with open_raw(path) as stream:
            table2 = list_partitions(stream)
        self.assertEqual(table2.partitions[0].offset, PUBLIC_NTFS_OFFSET)

    def test_bare_ntfs_volume(self) -> None:
        # Header-only synthetic bare volume (no mkntfs required in validate CI).
        image = build_synthetic_bare_ntfs_image(sector_count=16)
        table = list_partitions(io.BytesIO(image))
        self.assertEqual(table.scheme, "bare")
        self.assertEqual(len(table.partitions), 1)
        part = table.partitions[0]
        self.assertEqual(part.offset, 0)
        self.assertEqual(part.size, len(image))
        self.assertEqual(part.filesystem, "ntfs")
        self.assertTrue(part.processable)
        self.assertEqual(part.scheme, "bare")

        # Prefer the fetched mkntfs synthetic when present (full volume).
        if SYNTH_RAW.is_file():
            path_table = list_partitions(SYNTH_RAW)
            self.assertEqual(path_table.scheme, "bare")
            self.assertEqual(path_table.partitions[0].offset, 0)
            self.assertEqual(path_table.partitions[0].size, SYNTH_RAW.stat().st_size)
            self.assertTrue(path_table.partitions[0].processable)

    def test_gpt_synthetic(self) -> None:
        image = build_synthetic_gpt_image(partition_sectors=256, filesystem="ntfs")
        table = list_partitions(io.BytesIO(image))
        self.assertEqual(table.scheme, "gpt")
        self.assertEqual(len(table.partitions), 1)
        part = table.partitions[0]
        self.assertEqual(part.offset, 34 * SECTOR)
        self.assertEqual(part.size, 256 * SECTOR)
        self.assertEqual(part.filesystem, "ntfs")
        self.assertTrue(part.processable)
        self.assertEqual(part.scheme, "gpt")
        self.assertIn("EBD0A0A2", part.type_id.upper())

    def test_gpt_non_ntfs_listed_unsupported(self) -> None:
        image = build_synthetic_gpt_image(filesystem="unknown")
        table = list_partitions(io.BytesIO(image))
        part = table.partitions[0]
        self.assertFalse(part.processable)
        self.assertEqual(part.note, "not supported in v1")

    def test_mbr_non_ntfs_listed_unsupported(self) -> None:
        # Synthetic MBR with a FAT32-type primary and a FAT32 OEM boot sector.
        media = bytearray(4 * SECTOR)
        media[510:512] = b"\x55\xaa"
        entry = bytearray(16)
        entry[4] = 0x0C
        struct.pack_into("<I", entry, 8, 1)  # start LBA
        struct.pack_into("<I", entry, 12, 2)  # sectors
        media[446:462] = entry
        boot = bytearray(SECTOR)
        boot[3:11] = b"FAT32   "
        boot[510:512] = b"\x55\xaa"
        media[SECTOR : 2 * SECTOR] = boot

        table = list_partitions(io.BytesIO(bytes(media)))
        self.assertEqual(table.scheme, "mbr")
        part = table.partitions[0]
        self.assertEqual(part.filesystem, "fat32")
        self.assertFalse(part.processable)
        self.assertEqual(part.note, "not supported in v1")

    def test_bitlocker_bare_volume_error(self) -> None:
        sector = build_synthetic_bitlocker_boot_sector()
        with self.assertRaises(BitLockerVolumeError) as ctx:
            list_partitions(io.BytesIO(sector))
        message = str(ctx.exception).lower()
        self.assertIn("bitlocker", message)
        self.assertIn("-fve-fs-", message)

    def test_bitlocker_routing_golden(self) -> None:
        path = GOLDEN / "bitlocker_fve.bin"
        self.assertTrue(path.is_file(), "routing_golden/bitlocker_fve.bin missing")
        with self.assertRaises(BitLockerVolumeError) as ctx:
            list_partitions(path)
        self.assertIn("bitlocker", str(ctx.exception).lower())

    def test_bitlocker_gpt_partition_error(self) -> None:
        image = build_synthetic_gpt_image(filesystem="bitlocker")
        with self.assertRaises(BitLockerVolumeError) as ctx:
            list_partitions(io.BytesIO(image))
        self.assertIn("bitlocker", str(ctx.exception).lower())

    def test_corrupt_gpt_header_error(self) -> None:
        image = build_corrupt_gpt_header_image()
        with self.assertRaises(CorruptPartitionTableError) as ctx:
            list_partitions(io.BytesIO(image))
        self.assertIn("gpt", str(ctx.exception).lower())

    def test_corrupt_gpt_routing_golden(self) -> None:
        path = GOLDEN / "corrupt_gpt.bin"
        self.assertTrue(path.is_file(), "routing_golden/corrupt_gpt.bin missing")
        with self.assertRaises(CorruptPartitionTableError):
            list_partitions(path)

    def test_corrupt_gpt_crc_error(self) -> None:
        image = bytearray(build_synthetic_gpt_image())
        # Flip a byte inside the GPT header payload (after CRC field).
        image[SECTOR + 24] ^= 0xFF
        with self.assertRaises(CorruptPartitionTableError) as ctx:
            list_partitions(io.BytesIO(bytes(image)))
        self.assertIn("crc32", str(ctx.exception).lower())

    def test_path_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.dd"
            with self.assertRaises(Exception) as ctx:
                list_partitions(missing)
            self.assertIn("not found", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
