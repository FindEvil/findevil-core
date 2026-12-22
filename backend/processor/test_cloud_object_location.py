"""Tests for cloud object location metadata."""

from django.test import TestCase

from processor.integration_crypto import encrypt_secret
from processor.models import Organization, OrganizationStorageBackend, System
from processor.storage_backends.cloud_object_location import describe_cloud_object_location


class CloudObjectLocationTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="CloudOrg", folder_path="CloudOrg")
        self.system = System.objects.create(
            organization=self.org,
            name="HOST01",
            folder_path="HOST01",
        )
        self.object_key = (
            "find-evil/CloudOrg/HOST01/acquisitions/offline-collection/job_1_20260623/host.zip"
        )

    def test_without_storage_backend_returns_key_only(self):
        location = describe_cloud_object_location(self.org, self.object_key)
        self.assertIsNotNone(location)
        assert location is not None
        self.assertEqual(location["object_key"], self.object_key)
        self.assertIsNone(location["bucket"])
        self.assertIsNone(location["console_url"])

    def test_aws_s3_location_includes_uri_and_console(self):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AWS_S3,
            config={"bucket": "forensics-bucket", "region": "us-east-1"},
            credentials_encrypted=encrypt_secret("{}"),
        )
        location = describe_cloud_object_location(self.org, self.object_key)
        assert location is not None
        self.assertEqual(location["provider_label"], "AWS S3")
        self.assertEqual(location["bucket"], "forensics-bucket")
        self.assertEqual(location["region"], "us-east-1")
        self.assertEqual(location["storage_uri"], f"s3://forensics-bucket/{self.object_key}")
        self.assertIn("console.aws.amazon.com", location["console_url"])

    def test_oracle_oss_location_includes_namespace_and_console(self):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
            config={
                "bucket": "evidence",
                "region": "us-ashburn-1",
                "namespace": "axexample",
            },
            credentials_encrypted=encrypt_secret("{}"),
        )
        location = describe_cloud_object_location(self.org, self.object_key)
        assert location is not None
        self.assertEqual(location["provider_label"], "Oracle Object Storage")
        self.assertEqual(location["namespace"], "axexample")
        self.assertEqual(location["storage_uri"], f"s3://evidence/{self.object_key}")
        self.assertIn("cloud.oracle.com/object-storage", location["console_url"])


class OfflineJobCloudLocationApiTests(TestCase):
    def setUp(self):
        from django.contrib.auth.models import User
        from rest_framework.test import APIClient

        from processor.models import AcquisitionJob, UserProfile

        self.client = APIClient()
        self.user = User.objects.create_user(username="cloudloc", password="pass")
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="ApiCloudOrg", folder_path="ApiCloudOrg")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="SYS",
            folder_path="SYS",
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
            config={
                "bucket": "evidence",
                "region": "us-ashburn-1",
                "namespace": "axexample",
            },
            credentials_encrypted=encrypt_secret("{}"),
        )
        self.object_key = "find-evil/ApiCloudOrg/SYS/acquisitions/offline-collection/job_1/host.zip"
        self.job = AcquisitionJob.objects.create(
            organization=self.org,
            system=self.system,
            initiated_by=self.user,
            source=AcquisitionJob.SOURCE_OFFLINE,
            status=AcquisitionJob.STATUS_COMPLETE,
            summary={
                "total": 1,
                "succeeded": 1,
                "failed": 0,
                "upload_filename": "host.zip",
                "cloud_uploaded": True,
                "cloud_object_key": self.object_key,
            },
        )

    def test_offline_job_detail_includes_cloud_storage_location(self):
        res = self.client.get(f"/api/systems/{self.system.id}/acquisition-jobs/{self.job.id}/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        location = data["cloud_storage_location"]
        self.assertEqual(location["bucket"], "evidence")
        self.assertEqual(location["object_key"], self.object_key)
        self.assertIn("cloud.oracle.com", location["console_url"])
