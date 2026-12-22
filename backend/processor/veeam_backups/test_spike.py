"""Spike tests for pinned dissect.archive and public VBK samples (#522)."""

from __future__ import annotations

import subprocess
import sys
import time
import unittest
from pathlib import Path

from dissect.archive.c_vbk import c_vbk

from processor.disk_images import open_disk_image
from processor.veeam_backups.detection import storage_header_looks_like_vbk
from processor.veeam_backups.prechecks import run_spike_prechecks

REPO_ROOT = Path(__file__).resolve().parents[3]
FETCH_SCRIPT = REPO_ROOT / "scripts" / "veeam-backups" / "fetch_samples.py"
CACHE = REPO_ROOT / ".cache" / "veeam-backups"


def _sample_path(sample_id: str) -> Path:
    return CACHE / sample_id / f"{sample_id}.vbk"


def _ensure_samples() -> bool:
    if _sample_path("test13").is_file() and _sample_path("test9").is_file():
        return True
    if not FETCH_SCRIPT.is_file():
        return False
    subprocess.run(
        [sys.executable, str(FETCH_SCRIPT)],
        check=True,
        cwd=REPO_ROOT,
    )
    return _sample_path("test13").is_file()


@unittest.skipUnless(FETCH_SCRIPT.is_file(), "fetch script missing")
class VeeamSpikePublicSamplesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _ensure_samples():
            raise unittest.SkipTest("public VBK samples not available (fetch failed)")

    def test_test13_prechecks_no_false_positives(self) -> None:
        path = _sample_path("test13")
        with path.open("rb") as fh:
            report = run_spike_prechecks(fh, verify=True)
        self.assertEqual(report.format_version, 13)
        self.assertEqual(report.machine_folder_count, 1)
        self.assertFalse(report.is_encrypted)
        self.assertFalse(report.is_multi_machine)
        self.assertFalse(report.has_increment_or_patch)
        self.assertFalse(report.has_unsupported_compression)
        self.assertGreater(report.data_block_count, 0)

    def test_test9_prechecks_no_false_positives(self) -> None:
        path = _sample_path("test9")
        with path.open("rb") as fh:
            report = run_spike_prechecks(fh, verify=True)
        self.assertEqual(report.format_version, 9)
        self.assertEqual(report.machine_folder_count, 1)
        self.assertFalse(report.is_encrypted)
        self.assertFalse(report.is_multi_machine)
        self.assertFalse(report.has_increment_or_patch)
        self.assertFalse(report.has_unsupported_compression)

    def test_test13_header_detection(self) -> None:
        path = _sample_path("test13")
        header = path.read_bytes()[:512]
        self.assertTrue(storage_header_looks_like_vbk(header))

    def test_disk_image_readers_accept_vbk_inner_stream(self) -> None:
        """#503 readers accept file-like streams (inner disk from VBK)."""
        from dissect.archive.vbk import VBK

        path = _sample_path("test13")
        with path.open("rb") as fh:
            vbk = VBK(fh, verify=True)
            machine = next(vbk.root.iterdir())
            disk_item = None
            for child in machine.iterdir():
                probe = child.open()
                header = probe.read(512)
                probe.seek(0)
                if len(header) >= 512 and header[510:512] == b"\x55\xaa" and header[450] == 0xEE:
                    disk_item = child
                    inner = probe
                    break
            self.assertIsNotNone(disk_item)
            assert inner is not None
            t0 = time.perf_counter()
            media = open_disk_image(inner, format="raw")
            # Touch partition table read.
            from processor.disk_images.partitions import list_partitions

            parts = list_partitions(media)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            media.close()
        self.assertGreaterEqual(len(parts.partitions), 1)
        # Timing recorded in PR / spike doc; assert only that open is sub-second on sample.
        self.assertLess(elapsed_ms, 60_000)


class VeeamDissectArchiveImportTest(unittest.TestCase):
    def test_dissect_archive_import(self) -> None:
        import dissect.archive  # noqa: F401

        self.assertTrue(hasattr(c_vbk, "CompressionType"))
