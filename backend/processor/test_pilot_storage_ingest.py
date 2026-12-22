"""Tests for pilot object storage ingest, quota, and presigned upload."""

from __future__ import annotations

import os
import tempfile
import zipfile
from unittest.mock import MagicMock, patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import (
    AcquisitionJob,
    CompressedFile,
    Organization,
    OrganizationStorageBackend,
    System,
    UserProfile,
)
from processor.storage_backends.s3_client import presign_put_url
from processor.storage_backends.upload import raw_collection_object_key
from processor.tasks import ingest_from_cloud_task

User = get_user_model()

PLATFORM_SETTINGS = {
    "PLATFORM_STORAGE_PROVIDER": "aws_s3",
    "PLATFORM_STORAGE_BUCKET": "pilot-bucket",
    "PLATFORM_STORAGE_REGION": "us-east-1",
    "PLATFORM_STORAGE_ACCESS_KEY_ID": "AKIATEST",
    "PLATFORM_STORAGE_SECRET_ACCESS_KEY": "secret",
    "INGEST_SCRATCH_ROOT": None,
}


def make_tenant(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


@override_settings(**{**PLATFORM_SETTINGS, "INGEST_SCRATCH_ROOT": ""})
class PilotStorageIngestApiTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._scratch_dir = tempfile.mkdtemp(prefix="fe-ingest-test-")
        cls._settings_override = override_settings(INGEST_SCRATCH_ROOT=cls._scratch_dir)
        cls._settings_override.enable()

    @classmethod
    def tearDownClass(cls):
        cls._settings_override.disable()
        super().tearDownClass()

    def setUp(self):
        self.client = APIClient()
        self.org = Organization.objects.create(
            name="Pilot Org",
            folder_path="Pilot_Org",
            storage_used_bytes=0,
        )
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="HOST01",
        )
        self.user = make_tenant("pilot_user", self.org)
        self.other_user = make_tenant(
            "other_user", Organization.objects.create(name="Other", folder_path="Other")
        )
        self.client.force_authenticate(user=self.user)

    def _mock_s3(self):
        client = MagicMock()
        client.generate_presigned_url.return_value = "https://s3.example.com/presigned"
        client.upload_fileobj.return_value = None
        client.head_object.return_value = {"ContentLength": 1024}
        return client

    @patch("processor.views_upload.stream_upload_file", return_value=("abc123", 9))
    @patch("processor.tasks.ingest_from_cloud_task.delay")
    def test_platform_direct_upload_increases_quota(self, mock_ingest, _mock_upload):
        payload = SimpleUploadedFile("triage.zip", b"zip-bytes", content_type="application/zip")

        res = self.client.post(f"/api/systems/{self.system.id}/upload/", {"file": payload})
        self.assertEqual(res.status_code, 201, res.content)

        self.org.refresh_from_db()
        self.assertGreater(self.org.storage_used_bytes, 0)

        cf = CompressedFile.objects.get(system=self.system)
        self.assertTrue(cf.cloud_object_key.startswith("find-evil/Pilot_Org/HOST01/raw/"))
        self.assertEqual(cf.storage_provider, Organization.STORAGE_BACKEND_PLATFORM)
        mock_ingest.assert_called_once()

    @patch("processor.views_upload.stream_upload_file", return_value=("abc123", 9))
    @patch("processor.tasks.ingest_from_cloud_task.delay")
    def test_byob_upload_uses_customer_provider(self, mock_ingest, _mock_upload):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "customer-bucket"},
            credentials_encrypted=encrypt_secret(
                '{"access_key_id": "A", "secret_access_key": "B"}'
            ),
            verified_at=timezone.now(),
        )

        payload = SimpleUploadedFile("triage.zip", b"zip-bytes", content_type="application/zip")
        res = self.client.post(f"/api/systems/{self.system.id}/upload/", {"file": payload})
        self.assertEqual(res.status_code, 201, res.content)

        cf = CompressedFile.objects.get(system=self.system)
        self.assertEqual(cf.storage_provider, Organization.STORAGE_BACKEND_CUSTOMER)

    def test_quota_rejects_upload(self):
        self.org.storage_used_bytes = Organization.PILOT_STORAGE_LIMIT_BYTES - 512
        self.org.save(update_fields=["storage_used_bytes"])

        with patch(
            "processor.views_upload.stream_upload_file",
            side_effect=AssertionError("upload should not run"),
        ):
            payload = SimpleUploadedFile("big.zip", b"x" * 1024, content_type="application/zip")
            res = self.client.post(f"/api/systems/{self.system.id}/upload/", {"file": payload})
        self.assertEqual(res.status_code, 413)
        self.assertEqual(res.json()["code"], "storage_quota_exceeded")

    @patch("processor.storage_backends.s3_client.delete_objects_under_prefix", return_value=2)
    @patch("processor.storage_backends.s3_client.build_s3_client")
    def test_system_delete_removes_cloud_storage_prefix(
        self,
        mock_build_client,
        mock_delete_prefix,
    ):
        mock_client = MagicMock()
        mock_build_client.return_value = mock_client

        res = self.client.delete(f"/api/systems/{self.system.id}/")

        self.assertEqual(res.status_code, 204, res.content)
        self.assertFalse(System.objects.filter(id=self.system.id).exists())
        mock_delete_prefix.assert_called_once()
        args, kwargs = mock_delete_prefix.call_args
        self.assertEqual(args, (mock_client,))
        self.assertEqual(kwargs["bucket"], "pilot-bucket")
        self.assertEqual(kwargs["prefix"], "find-evil/Pilot_Org/HOST01")

    @patch("processor.storage_backends.upload.build_object_client")
    @patch("processor.tasks.ingest_from_cloud_task.delay")
    def test_presign_and_complete_flow(self, mock_ingest, mock_client):
        s3_client = self._mock_s3()
        s3_client.head_object.return_value = {"ContentLength": 5 * 1024**3}
        mock_client.return_value = s3_client

        presign_res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/presign/",
            {
                "filename": "large.zip",
                "content_type": "application/zip",
                "size_bytes": 5 * 1024**3,
            },
            format="json",
        )
        self.assertEqual(presign_res.status_code, 200, presign_res.content)
        data = presign_res.json()
        self.assertEqual(data["upload_method"], "presigned_put")
        self.assertIn("url", data)

        complete_res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/complete/",
            {
                "object_key": data["object_key"],
                "size_bytes": 5 * 1024**3,
            },
            format="json",
        )
        self.assertEqual(complete_res.status_code, 201, complete_res.content)
        mock_ingest.assert_called_once()

    @patch("processor.storage_backends.upload.build_object_client")
    @patch("processor.tasks.ingest_from_cloud_task.delay")
    def test_upload_complete_rejects_mismatched_object_size(
        self,
        mock_ingest,
        mock_client,
    ):
        mock_client.return_value = self._mock_s3()
        object_key = raw_collection_object_key(self.org, self.system, "large.zip")

        res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/complete/",
            {
                "object_key": object_key,
                "size_bytes": 5 * 1024**3,
            },
            format="json",
        )

        self.assertEqual(res.status_code, 400, res.content)
        self.assertEqual(CompressedFile.objects.count(), 0)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 0)
        mock_ingest.assert_not_called()

    def test_cross_tenant_presign_denied(self):
        self.client.force_authenticate(user=self.other_user)
        res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/presign/",
            {
                "filename": "x.zip",
                "content_type": "application/zip",
                "size_bytes": 1024,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)

    def test_presign_reserves_org_quota(self):
        with patch("processor.storage_backends.upload.build_object_client") as mock_client:
            mock_client.return_value = self._mock_s3()
            res = self.client.post(
                f"/api/systems/{self.system.id}/uploads/presign/",
                {
                    "filename": "large.zip",
                    "content_type": "application/zip",
                    "size_bytes": 1024,
                },
                format="json",
            )
        self.assertEqual(res.status_code, 200, res.content)
        self.org.refresh_from_db()
        self.assertEqual(self.org.storage_used_bytes, 1024)

    def test_repeated_presign_respects_quota(self):
        self.org.storage_limit_bytes = 2048
        self.org.save(update_fields=["storage_limit_bytes"])
        with patch("processor.storage_backends.upload.build_object_client") as mock_client:
            mock_client.return_value = self._mock_s3()
            first = self.client.post(
                f"/api/systems/{self.system.id}/uploads/presign/",
                {
                    "filename": "a.zip",
                    "content_type": "application/zip",
                    "size_bytes": 1536,
                },
                format="json",
            )
            second = self.client.post(
                f"/api/systems/{self.system.id}/uploads/presign/",
                {
                    "filename": "b.zip",
                    "content_type": "application/zip",
                    "size_bytes": 1024,
                },
                format="json",
            )
        self.assertEqual(first.status_code, 200, first.content)
        self.assertEqual(second.status_code, 413, second.content)
        self.assertEqual(second.json()["code"], "storage_quota_exceeded")

    def test_presign_url_is_put_object_only(self):
        client = MagicMock()
        presign_put_url(
            client,
            bucket="bucket",
            object_key="find-evil/Pilot_Org/HOST01/raw/a.zip",
            content_type="application/zip",
            expires_in=3600,
            max_content_length=1024,
        )
        client.generate_presigned_url.assert_called_once()
        args, kwargs = client.generate_presigned_url.call_args
        self.assertEqual(args[0], "put_object")
        self.assertEqual(kwargs["HttpMethod"], "PUT")
        self.assertEqual(kwargs["ExpiresIn"], 3600)
        self.assertEqual(kwargs["Params"]["ContentLength"], 1024)

    def test_raw_collection_object_key_layout(self):
        key = raw_collection_object_key(self.org, self.system, "collection.zip")
        self.assertEqual(key, "find-evil/Pilot_Org/HOST01/raw/collection.zip")

    @patch("processor.tasks._scan_and_parse_raw_folder")
    @patch("processor.tasks._extract_system_info_from_raw")
    @patch("processor.storage_backends.upload.download_resolved_object")
    @patch("processor.storage_backends.upload.build_object_client")
    def test_ingest_cleans_scratch_directory(
        self,
        mock_client,
        mock_download,
        mock_extract_info,
        mock_scan,
    ):
        mock_client.return_value = self._mock_s3()

        from processor.test_ingest_download_hashes import _digests_for_path

        def write_zip(_resolved, key, dest_path, **_kwargs):
            with zipfile.ZipFile(dest_path, "w") as zf:
                zf.writestr("readme.txt", "hello")
            return _digests_for_path(dest_path)

        mock_download.side_effect = write_zip
        mock_scan.return_value = {"message": "ok", "parsing_tasks": []}

        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Uploaded",
            cloud_object_key=raw_collection_object_key(self.org, self.system, "triage.zip"),
            size_bytes=0,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
        )

        job_dir = os.path.join(self._scratch_dir, str(cf.id))
        expected_raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        ingest_from_cloud_task(cf.id, defer_parsing=False)

        self.assertFalse(os.path.exists(job_dir))
        mock_scan.assert_called_once()
        self.assertEqual(mock_scan.call_args.args[1], expected_raw_folder)

    @patch("processor.acquisition_job_service.populate_offline_acquisition_after_discovery")
    @patch("processor.scanner_discovery.discover_scannable_artifacts", return_value=[])
    @patch("processor.tasks._scan_and_parse_raw_folder")
    @patch("processor.storage_backends.upload.download_resolved_object")
    @patch("processor.storage_backends.upload.build_object_client")
    def test_finalize_cloud_upload_parses_from_durable_raw_folder(
        self,
        mock_client,
        mock_download,
        mock_scan,
        _mock_discover,
        _mock_populate,
    ):
        mock_client.return_value = self._mock_s3()

        from processor.test_ingest_download_hashes import _digests_for_path

        def write_zip(_resolved, key, dest_path, **_kwargs):
            with zipfile.ZipFile(dest_path, "w") as zf:
                zf.writestr("readme.txt", "hello")
            return _digests_for_path(dest_path)

        mock_download.side_effect = write_zip
        mock_scan.return_value = {"message": "ok", "parsing_tasks": []}

        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Extracted",
            cloud_object_key=raw_collection_object_key(self.org, self.system, "triage.zip"),
            size_bytes=0,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
        )
        job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            source=AcquisitionJob.SOURCE_OFFLINE,
            status=AcquisitionJob.STATUS_RUNNING,
        )

        job_dir = os.path.join(self._scratch_dir, f"finalize-{job.id}")
        expected_raw_folder = os.path.join(
            settings.MEDIA_ROOT,
            self.org.folder_path,
            self.system.folder_path,
            "raw",
        )
        from processor.tasks import finalize_offline_evidence_task

        finalize_offline_evidence_task(self.system.id, job.id)

        self.assertFalse(os.path.exists(job_dir))
        mock_scan.assert_called_once()
        self.assertEqual(mock_scan.call_args.args[1], expected_raw_folder)
        cf.refresh_from_db()
        self.assertEqual(cf.status, "Extracted")

    @patch("processor.tasks.ingest_from_cloud_task.delay")
    def test_reingest_without_reupload(self, mock_ingest):
        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Failed",
            cloud_object_key=raw_collection_object_key(self.org, self.system, "triage.zip"),
            size_bytes=100,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
        )
        res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/reingest/",
            {"compressed_file_id": cf.id},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        mock_ingest.assert_called_once()
        args, kwargs = mock_ingest.call_args
        self.assertEqual(args[0], cf.id)

    @override_settings(INGEST_MAX_WORKER_ATTEMPTS=1)
    @patch("processor.offline_ingest.record_ingest_worker_attempt", return_value=2)
    def test_ingest_worker_attempt_limit_records_failed_progress(self, _mock_attempt):
        cf = CompressedFile.objects.create(
            organization=self.org,
            system=self.system,
            status="Uploaded",
            cloud_object_key=raw_collection_object_key(self.org, self.system, "triage.zip"),
            size_bytes=100,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
        )
        with self.assertRaises(RuntimeError):
            ingest_from_cloud_task.run(cf.id, defer_parsing=True)
        self.system.refresh_from_db()
        self.assertEqual(self.system.ingest_progress.get("phase"), "failed")
        self.assertEqual(self.system.ingest_progress.get("error_code"), "ingest_worker_lost")
        cf.refresh_from_db()
        self.assertEqual(cf.status, "Failed")


class OrganizationQuotaSerializerTests(TestCase):
    def test_organization_serializer_exposes_quota_fields(self):
        from processor.serializers import OrganizationSerializer

        org = Organization.objects.create(
            name="Q Org",
            folder_path="Q_Org",
            storage_limit_bytes=Organization.PILOT_STORAGE_LIMIT_BYTES,
            storage_used_bytes=Organization.PILOT_STORAGE_LIMIT_BYTES // 2,
        )
        data = OrganizationSerializer(org).data
        self.assertEqual(data["storage_limit_bytes"], Organization.PILOT_STORAGE_LIMIT_BYTES)
        self.assertEqual(data["storage_used_bytes"], Organization.PILOT_STORAGE_LIMIT_BYTES // 2)
        self.assertEqual(data["storage_used_percent"], 50.0)
