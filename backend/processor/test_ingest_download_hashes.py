"""Ingest download hashing (#538 / Spec v2 ticket 1)."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import zipfile
from unittest import mock

from django.test import TestCase, override_settings

from processor.models import CompressedFile, Organization, System
from processor.storage_backends.download_hashes import StreamingDownloadHashes
from processor.storage_backends.upload import raw_collection_object_key
from processor.tasks import ingest_from_cloud_task


def _digests_for_path(path: str) -> StreamingDownloadHashes:
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)
    size = os.path.getsize(path)
    return StreamingDownloadHashes(
        size_bytes=size,
        md5_hex=md5.hexdigest(),
        sha256_hex=sha256.hexdigest(),
    )


PLATFORM_STORAGE_SETTINGS = {
    "PLATFORM_STORAGE_PROVIDER": "aws_s3",
    "PLATFORM_STORAGE_BUCKET": "fabrikam-evidence",
    "PLATFORM_STORAGE_REGION": "us-east-1",
    "PLATFORM_STORAGE_ACCESS_KEY_ID": "AKIATEST",
    "PLATFORM_STORAGE_SECRET_ACCESS_KEY": "secret",
}


@override_settings(**PLATFORM_STORAGE_SETTINGS)
class IngestDownloadHashTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._scratch_dir = tempfile.mkdtemp(prefix="fe-hash-ingest-")
        cls._scratch_override = override_settings(INGEST_SCRATCH_ROOT=cls._scratch_dir)
        cls._scratch_override.enable()

    @classmethod
    def tearDownClass(cls):
        cls._scratch_override.disable()
        shutil.rmtree(cls._scratch_dir, ignore_errors=True)
        super().tearDownClass()

    def setUp(self) -> None:
        self.org = Organization.objects.create(name="OrgHashTest", folder_path="orghashtest")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST-A",
            folder_path="host-a",
            status="Pending",
        )

    @mock.patch("processor.offline_ingest.release_unzip_lock")
    @mock.patch("processor.offline_ingest.wait_for_unzip_lock")
    @mock.patch("processor.utils.verify_file_sha256")
    @mock.patch("processor.storage_backends.upload.build_object_client")
    @mock.patch("processor.storage_backends.upload.download_resolved_object")
    @mock.patch("processor.tasks._extract_system_info_from_raw")
    @mock.patch("processor.tasks._scan_and_parse_raw_folder")
    def test_download_hashes_without_second_sha_read(
        self,
        mock_scan,
        _mock_extract_info,
        mock_download,
        _mock_client,
        mock_verify_sha,
        _wait_lock,
        _release_lock,
    ):
        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            cloud_object_key=raw_collection_object_key(self.org, self.system, "evidence.zip"),
            size_bytes=0,
            sha256="",
        )

        captured: list[StreamingDownloadHashes] = []

        def _write(_resolved, _key, dest_path, on_progress=None, **_kwargs):
            with zipfile.ZipFile(dest_path, "w") as zf:
                zf.writestr("readme.txt", "hello")
            digests = _digests_for_path(dest_path)
            captured.append(digests)
            return digests

        mock_download.side_effect = _write
        mock_scan.return_value = {"message": "ok", "parsing_tasks": []}

        ingest_from_cloud_task(cf.id)

        mock_verify_sha.assert_not_called()
        cf.refresh_from_db()
        self.assertEqual(len(cf.md5), 32)
        self.assertEqual(len(cf.sha256), 64)
        self.assertEqual(len(captured), 1)
        self.assertEqual(cf.md5, captured[0].md5_hex)
        self.assertEqual(cf.sha256, captured[0].sha256_hex)

    @mock.patch("processor.offline_ingest.release_unzip_lock")
    @mock.patch("processor.offline_ingest.wait_for_unzip_lock")
    @mock.patch("processor.storage_backends.upload.download_resolved_object")
    @mock.patch("processor.tasks._extract_system_info_from_raw")
    @mock.patch("processor.tasks._scan_and_parse_raw_folder")
    def test_sha_mismatch_fails_ingest(
        self,
        mock_scan,
        _mock_extract_info,
        mock_download,
        _wait_lock,
        _release_lock,
    ):
        upload_sha = "a" * 64
        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            cloud_object_key=raw_collection_object_key(self.org, self.system, "evidence.zip"),
            size_bytes=0,
            sha256=upload_sha,
        )

        def _write(_resolved, _key, dest_path, on_progress=None, **_kwargs):
            with zipfile.ZipFile(dest_path, "w") as zf:
                zf.writestr("readme.txt", "different")
            digests = _digests_for_path(dest_path)
            self.assertNotEqual(digests.sha256_hex, upload_sha)
            return digests

        mock_download.side_effect = _write
        mock_scan.return_value = {"message": "ok", "parsing_tasks": []}

        with self.assertRaises(ValueError) as ctx:
            ingest_from_cloud_task(cf.id)
        self.assertIn("checksum", str(ctx.exception).lower())
