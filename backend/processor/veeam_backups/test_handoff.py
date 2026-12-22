"""Hand-off from VBK container to #503 listing (#524)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from processor.disk_images.constants import ERROR_NO_NTFS
from processor.veeam_backups.handoff import extract_veeam_handoff_payload

REPO_ROOT = Path(__file__).resolve().parents[3]
FETCH_SCRIPT = REPO_ROOT / "scripts" / "veeam-backups" / "fetch_samples.py"
CACHE = REPO_ROOT / ".cache" / "veeam-backups"
EXPECTED_LISTING = REPO_ROOT / "docs" / "veeam-backups" / "samples" / "expected-listing-test13.json"
LISTING_FIELDS = (
    "partition_index",
    "entry_number",
    "sequence",
    "full_path",
    "name",
    "type",
    "size",
    "is_deleted",
    "source",
)


def _sample_path(sample_id: str) -> Path:
    return CACHE / sample_id / f"{sample_id}.vbk"


def _ensure_samples() -> bool:
    if _sample_path("test13").is_file() and _sample_path("test9").is_file():
        return True
    if not FETCH_SCRIPT.is_file():
        return False
    subprocess.run([sys.executable, str(FETCH_SCRIPT)], check=True, cwd=REPO_ROOT)
    return _sample_path("test13").is_file()


def _project_rows(rows: list[dict]) -> list[dict]:
    projected = [{k: row[k] for k in LISTING_FIELDS} for row in rows]
    projected.sort(key=lambda r: (r["partition_index"], r["entry_number"], r["sequence"]))
    return projected


@unittest.skipUnless(FETCH_SCRIPT.is_file(), "fetch script missing")
class VeeamHandoffPublicSamplesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _ensure_samples():
            raise unittest.SkipTest("public VBK samples not available")

    def test_test13_listing_matches_independent_fixture(self) -> None:
        self.assertTrue(EXPECTED_LISTING.is_file(), "expected listing fixture missing")
        expected = json.loads(EXPECTED_LISTING.read_text(encoding="utf-8"))
        vbk = _sample_path("test13")
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td)
            result = extract_veeam_handoff_payload(
                {
                    "vbk_path": str(vbk),
                    "scratch_root": str(scratch),
                    "image_id": "public-test13",
                    "organization": 1,
                    "system": 1,
                    "uploaded_name": "sample13.vbk",
                    "verify": True,
                }
            )
        self.assertTrue(result["ok"], result)
        got = _project_rows(result["listing_rows"])
        self.assertEqual(got, expected)

    def test_test9_ends_no_ntfs_not_ready(self) -> None:
        vbk = _sample_path("test9")
        with tempfile.TemporaryDirectory() as td:
            result = extract_veeam_handoff_payload(
                {
                    "vbk_path": str(vbk),
                    "scratch_root": td,
                    "image_id": "public-test9",
                    "organization": 1,
                    "system": 1,
                    "uploaded_name": "sample9.vbk",
                    "verify": True,
                }
            )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_code"], ERROR_NO_NTFS)
        self.assertIn("No NTFS partition", result["error_message"])

    def test_provenance_fields_on_test13(self) -> None:
        vbk = _sample_path("test13")
        with tempfile.TemporaryDirectory() as td:
            result = extract_veeam_handoff_payload(
                {
                    "vbk_path": str(vbk),
                    "scratch_root": td,
                    "image_id": "prov-test13",
                    "organization": 1,
                    "system": 1,
                    "uploaded_name": "sample13.vbk",
                }
            )
        self.assertTrue(result["ok"], result)
        vbk_prov = result["vbk_provenance"]
        self.assertEqual(vbk_prov["file_name"], "sample13.vbk")
        self.assertGreater(vbk_prov["size_bytes"], 0)
        self.assertEqual(len(vbk_prov["sha256"]), 64)
        self.assertEqual(vbk_prov["format_version"], 13)
        self.assertTrue(vbk_prov["metadata_checksum_verified"])
        self.assertTrue(vbk_prov["machine_name"])

        self.assertEqual(len(result["mft_provenance"]), 1)
        mft_prov = result["mft_provenance"][0]
        self.assertIn("/", mft_prov["inner_path"])
        self.assertEqual(len(mft_prov["disk_stream_sha256"]), 64)
        self.assertEqual(mft_prov["partition_index"], 0)
        self.assertGreater(mft_prov["partition_offset"], 0)

    def test_uploaded_vbk_sha256_unchanged_after_processing(self) -> None:
        vbk = _sample_path("test13")
        with tempfile.TemporaryDirectory() as td:
            result = extract_veeam_handoff_payload(
                {
                    "vbk_path": str(vbk),
                    "scratch_root": td,
                    "image_id": "hash-test13",
                    "organization": 1,
                    "system": 1,
                    "uploaded_name": "sample13.vbk",
                }
            )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["uploaded_sha256"], result["uploaded_sha256_after"])

    def test_test13_no_whole_disk_copy_in_scratch(self) -> None:
        from processor.veeam_backups.container import open_veeam_backup

        vbk = _sample_path("test13")
        with vbk.open("rb") as fh:
            opened = open_veeam_backup(fh, file_name="sample13.vbk", verify=True)
            inner_size = opened.disks[0].size
        with tempfile.TemporaryDirectory() as td:
            scratch = Path(td)
            result = extract_veeam_handoff_payload(
                {
                    "vbk_path": str(vbk),
                    "scratch_root": str(scratch),
                    "image_id": "scratch-test13",
                    "organization": 1,
                    "system": 1,
                    "uploaded_name": "sample13.vbk",
                }
            )
            self.assertTrue(result["ok"], result)
            large_files = [
                p for p in scratch.rglob("*") if p.is_file() and p.stat().st_size >= inner_size
            ]
            self.assertEqual(large_files, [])
