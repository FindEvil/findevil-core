"""Veeam``.vbk`` ingest wiring tests (#525)."""

from __future__ import annotations

import hashlib
import logging
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.test import TestCase, override_settings

from processor.disk_images.constants import (
    ERROR_NO_NTFS,
    ERROR_NOT_ENOUGH_SCRATCH,
    ERROR_QUOTA_EXCEEDED,
    ERROR_TIMEOUT,
    ERROR_TOO_LARGE,
)
from processor.models import (
    CompressedFile,
    DiskImageFileListing,
    DiskImageProvenance,
    Organization,
    System,
    VeeamBackupProvenance,
)
from processor.offline_ingest import PHASE_FAILED, PHASE_READY
from processor.veeam_backups.errors import ERROR_CORRUPT, ERROR_MULTI_MACHINE, ERROR_VBK_IN_PACKAGE
from processor.veeam_backups.ingest import (
    VeeamIngestError,
    fail_vbk_in_package,
    looks_like_veeam_vbk,
    refuse_vbk_inside_package,
    run_veeam_extracting_image_phase,
    should_attempt_veeam_ingest,
    zip_archive_contains_vbk,
)
from processor.veeam_backups.subprocess_runner import (
    VeeamSubprocessError,
    run_veeam_handoff_subprocess,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FETCH_SCRIPT = REPO_ROOT / "scripts" / "veeam-backups" / "fetch_samples.py"
CACHE = REPO_ROOT / ".cache" / "veeam-backups"


def _sample_path(sample_id: str) -> Path:
    return CACHE / sample_id / f"{sample_id}.vbk"


def _ensure_samples() -> None:
    if _sample_path("test13").is_file():
        return
    if not FETCH_SCRIPT.is_file():
        raise unittest.SkipTest("fetch script missing")
    subprocess.run([sys.executable, str(FETCH_SCRIPT)], check=True, cwd=REPO_ROOT)
    if not _sample_path("test13").is_file():
        raise unittest.SkipTest("public VBK samples not available")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class VeeamIngestDetectionTests(unittest.TestCase):
    def test_raw_image_not_routed_as_vbk(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".dd") as tmp:
            tmp.write(b"\x00" * 512)
            tmp.flush()
            path = Path(tmp.name)
            self.assertFalse(should_attempt_veeam_ingest(path))

    def test_zip_with_vbk_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "collection.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("backup.vbk", b"\x09\x00\x00\x00" + b"\x00" * 300)
            self.assertTrue(zip_archive_contains_vbk(zpath))
            self.assertTrue(refuse_vbk_inside_package(zpath))


class VeeamSubprocessTimeoutTests(unittest.TestCase):
    def test_timeout_does_not_raise_worker_crash_to_caller(self) -> None:
        import subprocess as sp

        with patch(
            "processor.veeam_backups.subprocess_runner.subprocess.run",
            side_effect=sp.TimeoutExpired(cmd=["python"], timeout=1),
        ):
            with self.assertRaises(VeeamSubprocessError) as ctx:
                run_veeam_handoff_subprocess({"vbk_path": "/tmp/x.vbk"}, timeout_seconds=1)
            self.assertEqual(ctx.exception.code, ERROR_TIMEOUT)


@override_settings(
    INGEST_SCRATCH_ROOT=tempfile.mkdtemp(prefix="fe-veeam-ingest-"),
    DISK_IMAGE_MAX_BYTES=200 * 1024**3,
    DISK_IMAGE_MAX_BYTES_PER_MFT=64 * 1024 * 1024,
)
class VeeamIngestWiringTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        _ensure_samples()
        self.org = Organization.objects.create(
            name="contoso",
            folder_path="contoso",
            storage_limit_bytes=Organization.PILOT_STORAGE_LIMIT_BYTES,
            storage_used_bytes=0,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            folder_path="WS-01",
        )
        self.scratch = Path(tempfile.mkdtemp(prefix="veeam-scratch-"))
        self.raw = Path(tempfile.mkdtemp(prefix="veeam-raw-"))

    def tearDown(self) -> None:
        cache.clear()

    def _compressed(self, path: Path) -> CompressedFile:
        return CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Uploaded",
            cloud_object_key=f"orgs/{self.org.id}/systems/{self.system.id}/raw/{path.name}",
            size_bytes=path.stat().st_size,
            sha256=_sha256(path),
            storage_provider="platform",
        )

    def test_test13_integration_listing_and_provenance(self) -> None:
        vbk = _sample_path("test13")
        self.assertTrue(looks_like_veeam_vbk(vbk))
        cf = self._compressed(vbk)
        with patch("processor.tasks.process_parser_task.delay", return_value=MagicMock(id="t1")):
            result = run_veeam_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=vbk,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertTrue(result.get("handled"))
        self.assertGreater(int(result.get("listing_row_count") or 0), 0)
        self.assertTrue(VeeamBackupProvenance.objects.filter(system=self.system).exists())
        prov = VeeamBackupProvenance.objects.get(system=self.system)
        self.assertEqual(prov.sha256, cf.sha256)
        self.assertEqual(
            DiskImageProvenance.objects.filter(processed_file__system=self.system).count(), 1
        )
        self.assertEqual(
            DiskImageFileListing.objects.filter(system=self.system).count(),
            int(result.get("listing_stored") or 0),
        )
        cf.refresh_from_db()
        self.assertEqual(cf.status, "Extracted")
        self.assertGreater(cf.extracted_file_count, 0)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress.get("phase"), PHASE_READY)

    def test_test9_fails_with_no_ntfs_phase(self) -> None:
        vbk = _sample_path("test9")
        cf = self._compressed(vbk)
        with self.assertRaises(VeeamIngestError) as ctx:
            run_veeam_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=vbk,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertEqual(ctx.exception.code, ERROR_NO_NTFS)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress.get("phase"), PHASE_FAILED)

    def test_vbk_in_package_marks_failed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "collection.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("backup.vbk", b"\x00" * 64)
            cf = self._compressed(zpath)
            with self.assertRaises(VeeamIngestError) as ctx:
                fail_vbk_in_package(system=self.system, compressed_file=cf)
            self.assertEqual(ctx.exception.code, ERROR_VBK_IN_PACKAGE)

    def test_listing_rows_not_visible_on_other_system(self) -> None:
        other = System.objects.create(
            organization=self.org,
            name="WS-02",
            os="Windows",
            folder_path="WS-02",
        )
        vbk = _sample_path("test13")
        cf = self._compressed(vbk)
        with patch("processor.tasks.process_parser_task.delay", return_value=MagicMock(id="t1")):
            run_veeam_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=vbk,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertGreater(DiskImageFileListing.objects.filter(system=self.system).count(), 0)
        self.assertEqual(DiskImageFileListing.objects.filter(system=other).count(), 0)

    def test_log_capture_no_backup_inner_names(self) -> None:
        vbk = _sample_path("test13")
        cf = self._compressed(vbk)
        with self.assertLogs("processor.veeam_backups.ingest", level=logging.INFO) as log_capture:
            with patch(
                "processor.tasks.process_parser_task.delay",
                return_value=MagicMock(id="t1"),
            ):
                run_veeam_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=vbk,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        combined = "\n".join(log_capture.output)
        self.assertNotIn("summary.xml", combined)
        self.assertNotIn("GuestMembers", combined)
        self.assertIn("veeam_handoff_ok", combined)

    def test_scratch_refusal_sets_not_enough_scratch(self) -> None:
        vbk = _sample_path("test13")
        cf = self._compressed(vbk)
        with patch(
            "processor.veeam_backups.ingest.assert_scratch_capacity",
            side_effect=__import__(
                "processor.disk_images.limits", fromlist=["DiskImageLimitError"]
            ).DiskImageLimitError(ERROR_NOT_ENOUGH_SCRATCH),
        ):
            with self.assertRaises(VeeamIngestError) as ctx:
                run_veeam_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=vbk,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_NOT_ENOUGH_SCRATCH)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["phase"], PHASE_FAILED)

    def test_too_large_error_state(self) -> None:
        vbk = _sample_path("test13")
        cf = self._compressed(vbk)
        with override_settings(DISK_IMAGE_MAX_BYTES=1):
            with self.assertRaises(VeeamIngestError) as ctx:
                run_veeam_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=vbk,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_TOO_LARGE)

    def test_quota_exceeded_error_state(self) -> None:
        vbk = _sample_path("test13")
        self.org.storage_limit_bytes = 10
        self.org.storage_used_bytes = 0
        self.org.save(update_fields=["storage_limit_bytes", "storage_used_bytes"])
        cf = self._compressed(vbk)
        with self.assertRaises(VeeamIngestError) as ctx:
            run_veeam_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=vbk,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertEqual(ctx.exception.code, ERROR_QUOTA_EXCEEDED)

    def test_malformed_vbk_subprocess_corrupt(self) -> None:
        vbk = _sample_path("test13")
        truncated = vbk.read_bytes()[:4096]
        with tempfile.NamedTemporaryFile(suffix=".vbk", delete=False) as tmp:
            path = Path(tmp.name)
            path.write_bytes(truncated)
        try:
            cf = self._compressed(path)
            with patch(
                "processor.veeam_backups.ingest.run_veeam_handoff_subprocess",
                side_effect=VeeamSubprocessError(
                    ERROR_CORRUPT, "Veeam backup is corrupted or unreadable"
                ),
            ):
                with self.assertRaises(VeeamIngestError) as ctx:
                    run_veeam_extracting_image_phase(
                        system=self.system,
                        compressed_file=cf,
                        archive_path=path,
                        scratch_root=self.scratch,
                        raw_folder=self.raw,
                        use_subprocess=True,
                    )
            self.assertEqual(ctx.exception.code, ERROR_CORRUPT)
            self.system.refresh_from_db()
            self.assertEqual(self.system.ingest_progress.get("error_code"), ERROR_CORRUPT)
        finally:
            path.unlink(missing_ok=True)

    def test_handoff_error_message_preserved_for_wizard(self) -> None:
        """Spec v2 §11: count/type detail from handoff must reach ingest_progress."""
        detailed = (
            "Veeam backup contains 3 machines; use a per-machine backup or export one machine"
        )
        vbk = _sample_path("test13")
        cf = self._compressed(vbk)
        with patch(
            "processor.veeam_backups.ingest.run_veeam_handoff_subprocess",
            return_value={
                "ok": False,
                "error_code": ERROR_MULTI_MACHINE,
                "error_message": detailed,
            },
        ):
            with self.assertRaises(VeeamIngestError) as ctx:
                run_veeam_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=vbk,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=True,
                )
        self.assertEqual(ctx.exception.message, detailed)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress.get("error_code"), ERROR_MULTI_MACHINE)
        self.assertEqual(self.system.ingest_progress.get("error_message"), detailed)
