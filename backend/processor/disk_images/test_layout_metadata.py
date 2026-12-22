"""Partition layout + filesystem sniff on container metadata (#541)."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from processor.disk_images.filesystem_sniff import sniff_filesystem_at_offset
from processor.disk_images.metadata import STATUS_OK, STATUS_PARTIAL, read_container_metadata
from processor.disk_images.partitions import (
    build_synthetic_bitlocker_boot_sector,
    build_synthetic_gpt_image,
)
from processor.disk_images.readonly_counted import METADATA_READ_CAP_BYTES

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
CORPORA = CACHE / "digital-corpora"
PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"

CANON2_E01 = CORPORA / "nps-2009-canon2-gen6.E01"
NTFS1_E01 = CORPORA / "ntfs1-gen0.E01"
CANON2_URL = (
    "https://downloads.digitalcorpora.org/corpora/drives/nps-2009-canon2/nps-2009-canon2-gen6.E01"
)
CANON2_SHA256 = "10483722d84e0cefcb693b11dea2d32dbd3ad2f06f8c9656688c8c730fe41579"
NTFS1_URL = "https://downloads.digitalcorpora.org/corpora/drives/nps-2009-ntfs1/ntfs1-gen0.E01"
NTFS1_SHA256 = "96e525f53d50f986461151f8e9c07588633215477a6b8a3f744b2eeebe512460"

PUBLIC_NTFS_OFFSET = 65536
PUBLIC_NTFS_SECTORS = 518144


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _fetch_corpora(name: str, url: str, sha256: str) -> Path:
    CORPORA.mkdir(parents=True, exist_ok=True)
    path = CORPORA / name
    if path.is_file() and _sha256_file(path) == sha256:
        return path
    req = urllib.request.Request(url, headers={"User-Agent": "fe-disk-image-layout-541"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        data = resp.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise unittest.SkipTest(f"SHA-256 mismatch for {name}")
    path.write_bytes(data)
    return path


def _ensure_public_raw() -> Path:
    if PUBLIC_RAW.is_file():
        return PUBLIC_RAW
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest("fetch_samples.py missing")
    subprocess.run(
        [sys.executable, str(FETCH_SCRIPT), "--cache-dir", str(CACHE), "--skip-derive"],
        check=True,
        cwd=str(REPO_ROOT),
    )
    if not PUBLIC_RAW.is_file():
        raise unittest.SkipTest("public raw missing")
    return PUBLIC_RAW


class FilesystemSniffStubTest(unittest.TestCase):
    def test_ntfs_serial(self) -> None:
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        boot[510:512] = b"\x55\xaa"
        struct.pack_into("<I", boot, 0x48, 0xAABBCCDD)
        sniff = sniff_filesystem_at_offset(bytes(boot))
        self.assertEqual(sniff.filesystem, "ntfs")
        self.assertEqual(sniff.volume_serial, "AABBCCDD")

    def test_fat16_label_placeholder(self) -> None:
        boot = bytearray(512)
        boot[3:11] = b"FAT16   "
        boot[0x2B:0x36] = b"CONTOSO    "
        boot[510:512] = b"\x55\xaa"
        sniff = sniff_filesystem_at_offset(bytes(boot))
        self.assertEqual(sniff.filesystem, "fat16")
        self.assertEqual(sniff.volume_label, "CONTOSO")

    def test_fat16_camera_oem_bpb(self) -> None:
        """Canon digital-corpora canon2 uses ``PwrShot`` OEM text, not FAT16/MSDOS."""
        boot = bytearray(512)
        boot[0:3] = b"\xeb\x3c\x90"
        boot[3:11] = b"PwrShot "
        struct.pack_into("<H", boot, 11, 512)
        boot[13] = 32
        struct.pack_into("<H", boot, 14, 1)
        boot[16] = 2
        struct.pack_into("<H", boot, 17, 512)
        struct.pack_into("<H", boot, 19, 60749)
        boot[21] = 0xF8
        struct.pack_into("<H", boot, 22, 6)
        struct.pack_into("<H", boot, 24, 32)
        struct.pack_into("<H", boot, 26, 4)
        boot[0x26] = 0x29
        boot[0x2B:0x36] = b"CANON_DC   "
        boot[510:512] = b"\x55\xaa"
        sniff = sniff_filesystem_at_offset(bytes(boot))
        self.assertIn(sniff.filesystem, ("fat12", "fat16"))
        self.assertIn("FAT", sniff.display_name.upper())
        self.assertEqual(sniff.volume_label, "CANON_DC")

    def test_fat32_exfat_labels(self) -> None:
        fat32 = bytearray(512)
        fat32[3:11] = b"FAT32   "
        fat32[0x47:0x52] = b"PLACEHOLDER"
        fat32[510:512] = b"\x55\xaa"
        sniff_fat32 = sniff_filesystem_at_offset(bytes(fat32))
        self.assertEqual(sniff_fat32.filesystem, "fat32")
        self.assertEqual(sniff_fat32.volume_label, "PLACEHOLDER")

        exfat = bytearray(512)
        exfat[3:11] = b"EXFAT   "
        sniff_exfat = sniff_filesystem_at_offset(bytes(exfat))
        self.assertEqual(sniff_exfat.filesystem, "exfat")
        self.assertIsNone(sniff_exfat.volume_label)

    def test_bitlocker_stub(self) -> None:
        sniff = sniff_filesystem_at_offset(build_synthetic_bitlocker_boot_sector())
        self.assertEqual(sniff.filesystem, "bitlocker")
        self.assertIn("BitLocker", sniff.display_name)

    def test_ext4_xfs_apfs_refs_stubs(self) -> None:
        ext = bytearray(2048)
        struct.pack_into("<H", ext, 1024 + 0x38, 0xEF53)
        ext[1024 + 0x78 : 1024 + 0x88] = b"PLACEHOLDER"
        sniff_ext = sniff_filesystem_at_offset(bytes(ext))
        self.assertEqual(sniff_ext.filesystem, "ext4")
        self.assertEqual(sniff_ext.volume_label, "PLACEHOLDER")

        xfs = bytearray(512)
        xfs[0:4] = b"XFSB"
        xfs[0x6C : 0x6C + 12] = b"CONTOSO_VL  "
        sniff_xfs = sniff_filesystem_at_offset(bytes(xfs))
        self.assertEqual(sniff_xfs.filesystem, "xfs")
        self.assertEqual(sniff_xfs.volume_label, "CONTOSO_VL")

        apfs = bytearray(512)
        apfs[0:4] = b"NXSB"
        self.assertEqual(sniff_filesystem_at_offset(bytes(apfs)).filesystem, "apfs")

        refs = bytearray(512)
        refs[0:8] = b"ReFS    "
        self.assertEqual(sniff_filesystem_at_offset(bytes(refs)).filesystem, "refs")


class LayoutMetadataIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            import pyewf  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"pyewf unavailable: {exc}") from exc
        cls.canon2 = _fetch_corpora("nps-2009-canon2-gen6.E01", CANON2_URL, CANON2_SHA256)
        cls.ntfs1 = _fetch_corpora("ntfs1-gen0.E01", NTFS1_URL, NTFS1_SHA256)

    def test_canon2_mbr_fat16_partition(self) -> None:
        before = _sha256_file(self.canon2)
        record = read_container_metadata(self.canon2)
        self.assertEqual(record.status, STATUS_OK)
        self.assertEqual(record.fields["partition_table_type"].value, "mbr")
        parts = record.fields["partitions"].value
        self.assertEqual(len(parts), 1)
        part = parts[0]
        self.assertEqual(part["start_offset_bytes"], 51 * 512)
        self.assertEqual(part["sector_count"], 60749)
        self.assertEqual(part["mbr_type_byte"], "0x04")
        self.assertIn("FAT", part["filesystem"].upper())
        self.assertEqual(_sha256_file(self.canon2), before)

    def test_ntfs1_bare_volume(self) -> None:
        record = read_container_metadata(self.ntfs1)
        self.assertEqual(record.status, STATUS_OK)
        self.assertEqual(record.fields["partition_table_type"].value, "bare")
        parts = record.fields["partitions"].value
        self.assertEqual(len(parts), 1)
        self.assertEqual(parts[0]["start_offset_bytes"], 0)
        self.assertEqual(parts[0]["filesystem_code"], "ntfs")


class RawLayoutMetadataTest(unittest.TestCase):
    def test_public_raw_mbr_ntfs(self) -> None:
        path = _ensure_public_raw()
        before = _sha256_file(path)
        started = time.perf_counter()
        record = read_container_metadata(path)
        elapsed = time.perf_counter() - started
        self.assertEqual(record.status, STATUS_OK)
        parts = record.fields["partitions"].value
        self.assertEqual(parts[0]["start_offset_bytes"], PUBLIC_NTFS_OFFSET)
        self.assertEqual(parts[0]["size_bytes"], PUBLIC_NTFS_SECTORS * 512)
        self.assertEqual(parts[0]["mbr_type_byte"], "0x07")
        self.assertLessEqual(elapsed, 5.0)
        self.assertLessEqual(record.bytes_read, METADATA_READ_CAP_BYTES)
        self.assertEqual(_sha256_file(path), before)

    def test_synthetic_gpt_layout(self) -> None:
        image = build_synthetic_gpt_image(partition_sectors=256, filesystem="ntfs")
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as tmp:
            tmp.write(image)
            path = Path(tmp.name)
        try:
            record = read_container_metadata(path)
            self.assertEqual(record.status, STATUS_OK)
            self.assertEqual(record.fields["partition_table_type"].value, "gpt")
            self.assertEqual(
                record.fields["gpt_disk_id"].value,
                "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            )
            part = record.fields["partitions"].value[0]
            self.assertEqual(
                part["gpt_type_guid"],
                "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            )
            self.assertEqual(part["gpt_type_name"], "Basic data partition")
            self.assertEqual(part["first_lba"], 34)
        finally:
            path.unlink(missing_ok=True)

    def test_truncated_partition_preserves_container_fields(self) -> None:
        image = build_synthetic_gpt_image(partition_sectors=256, filesystem="ntfs")
        part_off = 34 * 512
        truncated = bytes(image[: part_off + 64])
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as tmp:
            tmp.write(truncated)
            path = Path(tmp.name)
        try:
            record = read_container_metadata(path)
            self.assertIn(record.status, (STATUS_OK, STATUS_PARTIAL))
            self.assertIn("sector_size", record.fields)
            self.assertIsNotNone(record.fields["sector_size"].value)
            self.assertIn("piece_count", record.fields)
        finally:
            path.unlink(missing_ok=True)

    def test_bitlocker_listed_not_opened(self) -> None:
        sector = build_synthetic_bitlocker_boot_sector()
        with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as tmp:
            tmp.write(sector)
            path = Path(tmp.name)
        try:
            record = read_container_metadata(path)
            self.assertEqual(record.status, STATUS_OK)
            part = record.fields["partitions"].value[0]
            self.assertEqual(part["filesystem"], "BitLocker (encrypted)")
            self.assertEqual(part["start_offset_bytes"], 0)
        finally:
            path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
