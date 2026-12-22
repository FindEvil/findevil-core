"""Tests for disk-image ingest wiring and safety (#512).

Acceptance criteria:
- Each error case ends in its specific state/message
- Malformed image cannot crash or hang the worker (subprocess timeout)
- Image SHA-256 unchanged after processing
- Non-image evidence records and flows unchanged (regression)
- Scratch check refuses when free scratch < image + $MFT

Public sample only (msuhanov); placeholders ``contoso`` / ``WS-01``.
"""

from __future__ import annotations

import hashlib
import os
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
    ERROR_BITLOCKER,
    ERROR_CORRUPT,
    ERROR_MISSING_PIECE,
    ERROR_NO_LISTING,
    ERROR_NO_NTFS,
    ERROR_NOT_ENOUGH_SCRATCH,
    ERROR_QUOTA_EXCEEDED,
    ERROR_TIMEOUT,
    ERROR_TOO_LARGE,
    ERROR_UNSUPPORTED,
)
from processor.disk_images.ingest import (
    DiskImageIngestError,
    detect_top_level_image_set,
    run_extracting_image_phase,
    should_attempt_disk_image_ingest,
)
from processor.disk_images.limits import (
    assert_image_within_max_size,
    assert_scratch_capacity,
    disk_image_max_bytes,
)
from processor.disk_images.lock import (
    acquire_disk_image_lock,
    release_disk_image_lock,
)
from processor.disk_images.subprocess_runner import (
    DiskImageSubprocessError,
    run_extract_subprocess,
)
from processor.models import (
    CompressedFile,
    DiskImageFileListing,
    DiskImageProvenance,
    Organization,
    ProcessedFile,
    System,
)
from processor.offline_ingest import PHASE_EXTRACTING_IMAGE, PHASE_FAILED, acquire_unzip_lock

REPO_ROOT = Path(__file__).resolve().parents[3]
CACHE = REPO_ROOT / ".cache" / "disk-images"
MANIFEST = REPO_ROOT / "docs" / "disk-images" / "samples" / "manifest.json"
FETCH_SCRIPT = REPO_ROOT / "scripts" / "disk-images" / "fetch_samples.py"
PUBLIC_RAW = CACHE / "msuhanov-ntfs-lastaccess" / "ntfs-lastaccess.raw"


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


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class DiskImageLimitsUnitTests(unittest.TestCase):
    def test_default_max_is_200_gib(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DISK_IMAGE_MAX_BYTES", None)
            # Without Django settings override, env/default applies.
            self.assertEqual(disk_image_max_bytes(), 200 * 1024**3)

    def test_too_large_refuses(self) -> None:
        with self.assertRaises(Exception) as ctx:
            assert_image_within_max_size(200 * 1024**3 + 1)
        self.assertEqual(ctx.exception.code, ERROR_TOO_LARGE)

    def test_scratch_check_refuses_when_free_too_small(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception) as ctx:
                assert_scratch_capacity(
                    tmp,
                    image_size_bytes=1000,
                    max_mft_bytes=500,
                    free_bytes=1000,  # need 1500
                )
            self.assertEqual(ctx.exception.code, ERROR_NOT_ENOUGH_SCRATCH)

    def test_scratch_check_allows_enough_space(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            assert_scratch_capacity(
                tmp,
                image_size_bytes=1000,
                max_mft_bytes=500,
                free_bytes=2000,
            )


class DiskImageLockUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        cache.clear()

    def tearDown(self) -> None:
        cache.clear()

    def test_per_system_lock_does_not_block_other_system(self) -> None:
        self.assertTrue(acquire_disk_image_lock(10))
        self.assertTrue(acquire_disk_image_lock(11))
        release_disk_image_lock(10)
        release_disk_image_lock(11)

    def test_disk_image_lock_independent_of_unzip_lock(self) -> None:
        self.assertTrue(acquire_unzip_lock(10))
        self.assertTrue(acquire_disk_image_lock(10))
        release_disk_image_lock(10)


class DiskImageSubprocessTimeoutTests(unittest.TestCase):
    def test_sleeping_worker_is_killed_at_timeout(self) -> None:
        with patch(
            "processor.disk_images.subprocess_runner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["python"], timeout=1),
        ):
            with self.assertRaises(DiskImageSubprocessError) as ctx:
                run_extract_subprocess({"primary_path": "/tmp/x"}, timeout_seconds=1)
            self.assertEqual(ctx.exception.code, ERROR_TIMEOUT)


@override_settings(
    INGEST_SCRATCH_ROOT=tempfile.mkdtemp(prefix="fe-disk-ingest-"),
    DISK_IMAGE_MAX_BYTES=200 * 1024**3,
    DISK_IMAGE_MAX_BYTES_PER_MFT=64 * 1024 * 1024,
)
class DiskImageIngestWiringTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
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
        self.scratch = Path(tempfile.mkdtemp(prefix="disk-img-scratch-"))
        self.raw = Path(tempfile.mkdtemp(prefix="disk-img-raw-"))

    def tearDown(self) -> None:
        cache.clear()

    def _compressed(self, path: Path, *, size: int | None = None) -> CompressedFile:
        return CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Uploaded",
            cloud_object_key=f"orgs/{self.org.id}/systems/{self.system.id}/raw/{path.name}",
            size_bytes=size if size is not None else path.stat().st_size,
            sha256=_sha256(path),
            storage_provider="platform",
        )

    def test_happy_path_extracts_mft_and_stores_provenance(self) -> None:
        raw = _ensure_public_raw()
        before = _sha256(raw)
        cf = self._compressed(raw)
        with patch("processor.tasks.process_parser_task.delay", return_value=MagicMock(id="t1")):
            result = run_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=raw,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertTrue(result["handled"])
        self.assertGreaterEqual(result["extracted_count"], 1)
        self.assertGreaterEqual(result.get("listing_stored") or 0, 1)
        self.assertEqual(_sha256(raw), before)
        self.assertEqual(result["image_sha256"], before)
        pf = ProcessedFile.objects.get(system=self.system, file_type="mft")
        self.assertEqual(pf.parser_name, "mft2es")
        self.assertTrue(Path(pf.file_path).is_file())
        prov = DiskImageProvenance.objects.get(processed_file=pf)
        self.assertEqual(prov.image_name, raw.name)
        self.assertEqual(prov.partition_index, 0)
        self.assertGreaterEqual(prov.partition_offset, 0)
        self.assertGreaterEqual(DiskImageFileListing.objects.filter(system=self.system).count(), 1)
        self.system.refresh_from_db()
        self.assertNotEqual(self.system.ingest_progress.get("phase"), PHASE_FAILED)

    def test_image_sha256_unchanged_after_processing(self) -> None:
        raw = _ensure_public_raw()
        before = _sha256(raw)
        cf = self._compressed(raw)
        with patch("processor.tasks.process_parser_task.delay", return_value=MagicMock(id="t1")):
            run_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=raw,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertEqual(_sha256(raw), before)

    def test_scratch_refusal_sets_not_enough_scratch(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw)
        with patch(
            "processor.disk_images.ingest.assert_scratch_capacity",
            side_effect=__import__(
                "processor.disk_images.limits", fromlist=["DiskImageLimitError"]
            ).DiskImageLimitError(ERROR_NOT_ENOUGH_SCRATCH),
        ):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_NOT_ENOUGH_SCRATCH)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["phase"], PHASE_FAILED)
        self.assertEqual(self.system.ingest_progress["error_code"], ERROR_NOT_ENOUGH_SCRATCH)

    def test_too_large_error_state(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw, size=raw.stat().st_size)
        with override_settings(DISK_IMAGE_MAX_BYTES=1):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_TOO_LARGE)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["error_code"], ERROR_TOO_LARGE)

    def test_quota_exceeded_error_state(self) -> None:
        raw = _ensure_public_raw()
        self.org.storage_limit_bytes = 10
        self.org.storage_used_bytes = 0
        self.org.save(update_fields=["storage_limit_bytes", "storage_used_bytes"])
        cf = self._compressed(raw)
        with self.assertRaises(DiskImageIngestError) as ctx:
            run_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=raw,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
        self.assertEqual(ctx.exception.code, ERROR_QUOTA_EXCEEDED)

    def test_missing_piece_error_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zip_path = root / "split.zip"
            # Only .001 — pretend a multi-piece set is incomplete by raising
            # from grouping.
            piece = root / "disk.001"
            piece.write_bytes(b"\x00" * 512)
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.write(piece, arcname="disk.001")
            cf = self._compressed(zip_path)
            with patch(
                "processor.disk_images.ingest.stage_image_set_from_zip",
                side_effect=__import__(
                    "processor.disk_images.errors", fromlist=["MissingPieceError"]
                ).MissingPieceError("missing raw split piece: disk.002"),
            ):
                with self.assertRaises(DiskImageIngestError) as ctx:
                    run_extracting_image_phase(
                        system=self.system,
                        compressed_file=cf,
                        archive_path=zip_path,
                        scratch_root=self.scratch,
                        raw_folder=self.raw,
                        use_subprocess=False,
                    )
            self.assertEqual(ctx.exception.code, ERROR_MISSING_PIECE)

    def test_unsupported_snapshot_error_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "child.vmdk"
            path.write_text(
                '# Disk DescriptorFile\nparentFileNameHint="parent.vmdk"\n'
                'RW 64 SPARSE "child-s001.vmdk"\n',
                encoding="utf-8",
            )
            (Path(tmp) / "child-s001.vmdk").write_bytes(b"\x00" * 1024)
            cf = self._compressed(path)
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=path,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
            self.assertIn(ctx.exception.code, {ERROR_UNSUPPORTED, ERROR_CORRUPT})

    def test_bitlocker_maps_to_bitlocker_code(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw)
        with patch(
            "processor.disk_images.ingest_core.extract_and_list_image",
            side_effect=__import__(
                "processor.disk_images.errors", fromlist=["BitLockerVolumeError"]
            ).BitLockerVolumeError("FVE volume"),
        ):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_BITLOCKER)

    def test_no_listing_error_state(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw)

        class _Empty:
            extracted = ()
            rows = ()
            notes = ()

        with patch(
            "processor.disk_images.ingest_core.extract_and_list_image",
            return_value=_Empty(),
        ):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_NO_LISTING)

    def test_no_ntfs_error_state(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw)

        class _Empty:
            extracted = ()
            rows = ()
            notes = ("partition 0 filesystem=fat32 not supported in v1; skipped",)

        with patch(
            "processor.disk_images.ingest_core.extract_and_list_image",
            return_value=_Empty(),
        ):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=False,
                )
        self.assertEqual(ctx.exception.code, ERROR_NO_NTFS)

    def test_corrupt_error_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "broken.dd"
            junk.write_bytes(b"not-a-disk-image" * 64)
            # Force detection as disk image via extension + detector bypass.
            cf = self._compressed(junk)
            with patch(
                "processor.disk_images.ingest.detect_top_level_image_set",
                return_value=__import__(
                    "processor.disk_images.grouping", fromlist=["DiskImageSet"]
                ).DiskImageSet(format="raw", primary_path=junk, piece_paths=(junk,)),
            ):
                with self.assertRaises(DiskImageIngestError) as ctx:
                    run_extracting_image_phase(
                        system=self.system,
                        compressed_file=cf,
                        archive_path=junk,
                        scratch_root=self.scratch,
                        raw_folder=self.raw,
                        use_subprocess=False,
                    )
            self.assertIn(
                ctx.exception.code,
                {ERROR_CORRUPT, ERROR_NO_NTFS, ERROR_NO_LISTING, ERROR_UNSUPPORTED},
            )

    def test_subprocess_timeout_error_state(self) -> None:
        raw = _ensure_public_raw()
        cf = self._compressed(raw)
        with patch(
            "processor.disk_images.ingest.run_extract_subprocess",
            side_effect=DiskImageSubprocessError(ERROR_TIMEOUT),
        ):
            with self.assertRaises(DiskImageIngestError) as ctx:
                run_extracting_image_phase(
                    system=self.system,
                    compressed_file=cf,
                    archive_path=raw,
                    scratch_root=self.scratch,
                    raw_folder=self.raw,
                    use_subprocess=True,
                )
        self.assertEqual(ctx.exception.code, ERROR_TIMEOUT)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress["error_code"], ERROR_TIMEOUT)

    def test_non_image_zip_not_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "collection.zip"
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.writestr("Windows/System32/config/SYSTEM", b"regf" + b"\x00" * 100)
            self.assertFalse(should_attempt_disk_image_ingest(zip_path))
            cf = self._compressed(zip_path)
            result = run_extracting_image_phase(
                system=self.system,
                compressed_file=cf,
                archive_path=zip_path,
                scratch_root=self.scratch,
                raw_folder=self.raw,
                use_subprocess=False,
            )
            self.assertFalse(result["handled"])
            self.assertEqual(ProcessedFile.objects.filter(system=self.system).count(), 0)

    def test_detect_top_level_raw_image(self) -> None:
        raw = _ensure_public_raw()
        found = detect_top_level_image_set(raw)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.format, "raw")

    def test_extracting_image_phase_constant(self) -> None:
        self.assertEqual(PHASE_EXTRACTING_IMAGE, "extracting_image")
