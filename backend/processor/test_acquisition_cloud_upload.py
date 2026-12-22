"""Tests for acquisition cloud upload (Phase 2)."""

import os
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from processor.integration_crypto import encrypt_secret
from processor.models import (
    Organization,
    OrganizationFalconIntegration,
    OrganizationStorageBackend,
    System,
    SystemAcquisition,
    UserProfile,
)
from processor.storage_backends.edr_paths import acquisition_edr_folder
from processor.storage_backends.s3_client import (
    APP_OBJECT_STORAGE_PREFIX,
    build_object_key,
    normalize_prefix,
)
from processor.storage_backends.upload import (
    acquisition_object_key,
    persist_and_upload_acquisition,
)

User = get_user_model()


class AcquisitionObjectKeyTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="EvilOrg", folder_path="EvilOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="HOST01",
        )

    def test_builds_falcon_key_with_job_folder(self):
        key = acquisition_object_key(
            self.org,
            self.system,
            "hosts_20250619_120000.7z",
            edr_provider="falcon",
            job_folder="job_42_20250619_120000",
        )
        self.assertEqual(
            key,
            "find-evil/EvilOrg/HOST01/acquisitions/falcon/job_42_20250619_120000/hosts_20250619_120000.7z",
        )

    def test_builds_falcon_key_with_app_prefix(self):
        key = acquisition_object_key(
            self.org,
            self.system,
            "hosts_20250619_120000.7z",
            edr_provider="falcon",
        )
        self.assertEqual(
            key,
            "find-evil/EvilOrg/HOST01/acquisitions/falcon/hosts_20250619_120000.7z",
        )

    def test_builds_sentinelone_key(self):
        key = acquisition_object_key(
            self.org,
            self.system,
            "hosts.7z",
            edr_provider="sentinelone",
        )
        self.assertEqual(
            key,
            "find-evil/EvilOrg/HOST01/acquisitions/sentinelone/hosts.7z",
        )

    def test_builds_offline_collection_key(self):
        key = acquisition_object_key(
            self.org,
            self.system,
            "A72_HSUCHINI.zip",
            edr_provider="offline",
            job_folder="job_7_20250623_150000",
        )
        self.assertEqual(
            key,
            "find-evil/EvilOrg/HOST01/acquisitions/offline-collection/job_7_20250623_150000/A72_HSUCHINI.zip",
        )

    def test_acquisition_edr_folder(self):
        self.assertEqual(acquisition_edr_folder("falcon"), "falcon")
        self.assertEqual(acquisition_edr_folder("sentinelone"), "sentinelone")
        self.assertEqual(acquisition_edr_folder("offline"), "offline-collection")
        self.assertEqual(acquisition_edr_folder("velociraptor"), "velociraptor")
        self.assertEqual(acquisition_edr_folder("cloud_intake"), "cloud-intake")

    def test_app_storage_prefix_constant(self):
        self.assertEqual(APP_OBJECT_STORAGE_PREFIX, "find-evil")

    def test_normalize_prefix(self):
        self.assertEqual(normalize_prefix("find-evil/"), "find-evil/")
        self.assertEqual(normalize_prefix("find-evil"), "find-evil/")
        self.assertEqual(normalize_prefix(""), "")

    def test_build_object_key_skips_empty_parts(self):
        self.assertEqual(build_object_key("pre/", "a", "", "b"), "pre/a/b")


@override_settings(MEDIA_ROOT="/tmp/acquisition_cloud_test")
class PersistAndUploadAcquisitionTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org", folder_path="Org")
        self.system = System.objects.create(
            organization=self.org,
            name="SYS",
            folder_path="SYS",
        )

    def test_persists_without_storage_backend(self):
        fields = persist_and_upload_acquisition(
            self.system,
            remote_path="C:\\Windows\\hosts",
            saved_path="/tmp/acquisition_cloud_test/Org/SYS/acquisitions/file.7z",
            saved_filename="file.7z",
            sha256="abc",
            size_bytes=100,
        )
        self.assertFalse(fields["cloud_uploaded"])
        self.assertIsNone(fields["cloud_object_key"])
        self.assertIsNone(fields["cloud_upload_error"])
        acquisition = SystemAcquisition.objects.get(id=fields["acquisition_id"])
        self.assertEqual(acquisition.local_filename, "file.7z")

    @patch("processor.storage_backends.upload.upload_acquisition_for_organization")
    def test_uploads_when_storage_configured(self, mock_upload):
        mock_upload.return_value = (
            True,
            "ok",
            "find-evil/Org/SYS/acquisitions/falcon/file.7z",
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
            config={
                "namespace": "ns",
                "region": "us-phoenix-1",
                "bucket": "bucket",
            },
            credentials_encrypted=encrypt_secret('{"access_key":"a","secret_key":"b"}'),
            verified_at=timezone.now(),
        )

        progress = []
        fields = persist_and_upload_acquisition(
            self.system,
            remote_path="C:\\Windows\\hosts",
            saved_path="/tmp/acquisition_cloud_test/Org/SYS/acquisitions/file.7z",
            saved_filename="file.7z",
            sha256="abc",
            size_bytes=100,
            edr_provider="falcon",
            on_progress=lambda phase, message: progress.append((phase, message)),
        )

        self.assertTrue(fields["cloud_uploaded"])
        self.assertEqual(
            fields["cloud_object_key"],
            "find-evil/Org/SYS/acquisitions/falcon/file.7z",
        )
        self.assertIsNone(fields["cloud_upload_error"])
        self.assertEqual(
            progress,
            [("cloud_upload", "Uploading acquisition to organization storage")],
        )
        mock_upload.assert_called_once()
        self.assertEqual(mock_upload.call_args.kwargs["edr_provider"], "falcon")
        acquisition = SystemAcquisition.objects.get(id=fields["acquisition_id"])
        self.assertTrue(acquisition.cloud_uploaded)

    @patch("processor.storage_backends.upload.upload_acquisition_for_organization")
    def test_upload_failure_does_not_fail_acquire_persistence(self, mock_upload):
        mock_upload.return_value = (
            False,
            "403 Forbidden",
            "find-evil/Org/SYS/acquisitions/falcon/file.7z",
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"region": "us-east-1", "bucket": "bucket"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=timezone.now(),
        )

        fields = persist_and_upload_acquisition(
            self.system,
            remote_path="C:\\Windows\\hosts",
            saved_path="/tmp/acquisition_cloud_test/Org/SYS/acquisitions/file.7z",
            saved_filename="file.7z",
            sha256="abc",
            size_bytes=100,
            edr_provider="falcon",
        )

        self.assertFalse(fields["cloud_uploaded"])
        self.assertEqual(fields["cloud_upload_error"], "403 Forbidden")
        acquisition = SystemAcquisition.objects.get(id=fields["acquisition_id"])
        self.assertEqual(acquisition.cloud_upload_error, "403 Forbidden")


@override_settings(MEDIA_ROOT="/tmp/offline_cloud_test")
class OfflineCollectionCloudUploadTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org", folder_path="Org")
        self.system = System.objects.create(
            organization=self.org,
            name="SYS",
            folder_path="SYS",
        )
        os.makedirs("/tmp/offline_cloud_test/Org/SYS/compressed_files", exist_ok=True)
        self.zip_path = "/tmp/offline_cloud_test/Org/SYS/compressed_files/host.zip"
        with open(self.zip_path, "wb") as handle:
            handle.write(b"offline-evidence")

    @patch("processor.storage_backends.upload.upload_acquisition_for_organization")
    def test_upload_offline_collection_zip(self, mock_upload):
        from processor.storage_backends.upload import upload_offline_collection_zip

        mock_upload.return_value = (
            True,
            "ok",
            "find-evil/Org/SYS/acquisitions/offline-collection/host.zip",
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
            config={
                "namespace": "ns",
                "region": "us-phoenix-1",
                "bucket": "bucket",
            },
            credentials_encrypted=encrypt_secret('{"access_key":"a","secret_key":"b"}'),
            verified_at=timezone.now(),
        )

        fields = upload_offline_collection_zip(
            self.system,
            local_path=self.zip_path,
            filename="host.zip",
        )

        self.assertTrue(fields["cloud_uploaded"])
        self.assertEqual(
            fields["cloud_object_key"],
            "find-evil/Org/SYS/acquisitions/offline-collection/host.zip",
        )
        mock_upload.assert_called_once()
        self.assertEqual(mock_upload.call_args.kwargs["edr_provider"], "offline")


class AcquireFalconFileCloudUploadTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Org", folder_path="Org")
        self.system = System.objects.create(
            organization=self.org,
            name="SYS",
            folder_path="SYS",
            system_metadata={"edr_system_id": "a" * 32, "edr_online_state": "online"},
        )
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="client",
            client_secret_encrypted=encrypt_secret("secret"),
            connected_at=timezone.now(),
        )

    @patch("processor.storage_backends.upload.persist_and_upload_acquisition")
    @patch("processor.falcon_acquire.acquire_file_from_device")
    @patch("processor.falcon_crypto.decrypt_secret", return_value="secret")
    def test_acquire_task_returns_cloud_fields(self, mock_decrypt, mock_acquire_file, mock_persist):
        from processor.falcon_acquire import AcquireResult
        from processor.tasks import acquire_falcon_file

        self.system.system_info_source = "edr_api"
        self.system.system_metadata = {
            "edr_system_id": "c" * 32,
            "edr_online_state": "online",
        }
        self.system.save()
        OrganizationFalconIntegration.objects.filter(organization=self.org).update(
            capabilities_snapshot={
                "capabilities": [{"id": "rtr_acquire", "available": True}],
            }
        )

        mock_acquire_file.return_value = AcquireResult(
            success=True,
            saved_path="/tmp/file.7z",
            saved_filename="file.7z",
            extracted_files=["/tmp/extracted/a.txt"],
            sha256="deadbeef",
            size_bytes=42,
            remote_path="C:\\Windows\\hosts",
        )

        def persist_side_effect(*args, **kwargs):
            acquisition = SystemAcquisition.objects.create(
                system=self.system,
                organization=self.org,
                job=kwargs.get("job"),
                remote_path=kwargs.get("remote_path", ""),
                local_filename=kwargs.get("saved_filename", "file.7z"),
                local_path=kwargs.get("saved_path", "/tmp/file.7z"),
                sha256=kwargs.get("sha256", "deadbeef"),
                size_bytes=kwargs.get("size_bytes", 42),
                cloud_object_key="find-evil/Org/SYS/acquisitions/falcon/file.7z",
                cloud_uploaded_at=timezone.now(),
            )
            return {
                "cloud_uploaded": True,
                "cloud_object_key": acquisition.cloud_object_key,
                "cloud_upload_error": None,
                "acquisition_id": acquisition.id,
            }

        mock_persist.side_effect = persist_side_effect
        with patch.object(acquire_falcon_file, "update_state"):
            result = acquire_falcon_file.run(self.system.id, "C:\\Windows\\hosts")

        self.assertTrue(result["success"])
        self.assertTrue(result["cloud_uploaded"])
        self.assertEqual(
            result["cloud_object_key"],
            "find-evil/Org/SYS/acquisitions/falcon/file.7z",
        )
        mock_persist.assert_called_once()
        self.assertEqual(mock_persist.call_args.kwargs["edr_provider"], "falcon")


class AcquisitionsListApiTests(TestCase):
    def setUp(self):
        self.client = __import__("rest_framework.test", fromlist=["APIClient"]).APIClient()
        self.user = User.objects.create_user(username="acq_tester", password="testpass")
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="Org", folder_path="Org")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="SYS",
            folder_path="SYS",
        )

    def test_list_includes_cloud_fields(self):
        SystemAcquisition.objects.create(
            system=self.system,
            organization=self.org,
            remote_path="C:\\Windows\\hosts",
            local_filename="file.7z",
            local_path="/tmp/file.7z",
            size_bytes=100,
            cloud_object_key="find-evil/Org/SYS/acquisitions/falcon/file.7z",
            cloud_uploaded_at=timezone.now(),
        )

        res = self.client.get(f"/api/systems/{self.system.id}/acquisitions/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(len(data["files"]), 1)
        self.assertTrue(data["files"][0]["cloud_uploaded"])
        self.assertEqual(
            data["files"][0]["cloud_object_key"],
            "find-evil/Org/SYS/acquisitions/falcon/file.7z",
        )
