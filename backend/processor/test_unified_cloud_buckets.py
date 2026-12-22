"""Unified cloud bucket model, migration, and API."""

from __future__ import annotations

import json
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import (
    Organization,
    OrganizationCloudBucket,
    OrganizationIntakeBucket,
    OrganizationStorageBackend,
    UserProfile,
)
from processor.storage_backends.cloud_buckets import sync_legacy_storage_backend_from_cloud_bucket
from processor.storage_backends.resolver import resolve_storage_for_organization

User = get_user_model()


class UnifiedCloudBucketBackfillTests(TestCase):
    def test_backfill_from_legacy_tables(self):
        from processor.storage_backends.cloud_buckets import (
            ensure_cloud_bucket_from_legacy_storage,
            ensure_cloud_buckets_from_legacy_intake,
        )

        org = Organization.objects.create(name="Migrate Org", folder_path="Migrate_Org")
        creds = encrypt_secret('{"access_key_id":"A","secret_access_key":"B"}')
        OrganizationStorageBackend.objects.create(
            organization=org,
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "write-bucket"},
            credentials_encrypted=creds,
            verified_at=timezone.now(),
        )
        OrganizationIntakeBucket.objects.create(
            organization=org,
            name="pull-bucket",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "read-bucket", "prefix": "intake/"},
            credentials_encrypted=creds,
            verified_at=timezone.now(),
        )

        ensure_cloud_bucket_from_legacy_storage(org)
        ensure_cloud_buckets_from_legacy_intake(org)

        self.assertEqual(OrganizationCloudBucket.objects.filter(organization=org).count(), 2)
        active = OrganizationCloudBucket.objects.get(organization=org, is_active_storage=True)
        self.assertEqual(active.config["bucket"], "write-bucket")
        import_row = OrganizationCloudBucket.objects.get(organization=org, allow_intake=True)
        self.assertEqual(import_row.name, "pull-bucket")


class UnifiedCloudBucketApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(
            username="cloud_bucket_admin", password="testpass", is_staff=True
        )
        self.org = Organization.objects.create(name="Cloud Org", folder_path="Cloud_Org")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.client.force_authenticate(user=self.user)

    @patch("processor.views_cloud_buckets.test_cloud_bucket_roles")
    def test_create_storage_and_intake_roles(self, mock_test):
        mock_test.return_value = (True, "ok")
        res = self.client.post(
            f"/api/organizations/{self.org.id}/cloud-buckets/",
            {
                "name": "Dual bucket",
                "provider": "aws_s3",
                "config": {"region": "us-east-1", "bucket": "dual-bucket"},
                "credentials": {"access_key_id": "A", "secret_access_key": "B"},
                "allow_storage": True,
                "allow_intake": True,
                "is_active_storage": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 201, res.content)
        row = OrganizationCloudBucket.objects.get(organization=self.org)
        self.assertTrue(row.allow_storage)
        self.assertTrue(row.allow_intake)
        self.assertTrue(row.is_active_storage)

    @patch("processor.views_cloud_buckets.test_cloud_bucket_roles")
    def test_resolver_uses_active_storage_bucket(self, mock_test):
        mock_test.return_value = (True, "ok")
        creds = encrypt_secret(json.dumps({"access_key_id": "A", "secret_access_key": "B"}))
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Active",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "active-bucket"},
            credentials_encrypted=creds,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=timezone.now(),
        )
        resolved = resolve_storage_for_organization(self.org)
        self.assertEqual(resolved.bucket, "active-bucket")

    @patch("processor.views_cloud_buckets.test_cloud_bucket_roles")
    def test_intake_only_bucket_does_not_clear_legacy_active_storage(self, mock_test):
        mock_test.return_value = (True, "ok")
        active_creds = encrypt_secret(json.dumps({"access_key_id": "A", "secret_access_key": "B"}))
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Active storage",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "active-bucket"},
            credentials_encrypted=active_creds,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=timezone.now(),
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "active-bucket"},
            credentials_encrypted=active_creds,
            verified_at=timezone.now(),
        )

        res = self.client.post(
            f"/api/organizations/{self.org.id}/cloud-buckets/",
            {
                "name": "Import only",
                "provider": "aws_s3",
                "config": {"region": "us-east-1", "bucket": "import-bucket", "prefix": "in/"},
                "credentials": {"access_key_id": "C", "secret_access_key": "D"},
                "allow_storage": False,
                "allow_intake": True,
                "is_active_storage": False,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 201, res.content)

        legacy = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertEqual(legacy.config["bucket"], "active-bucket")
        active = OrganizationCloudBucket.objects.get(organization=self.org, is_active_storage=True)
        self.assertEqual(active.config["bucket"], "active-bucket")

    @patch("processor.views_cloud_buckets.test_cloud_bucket_roles")
    def test_second_storage_bucket_not_active_preserves_legacy_active_row(self, mock_test):
        mock_test.return_value = (True, "ok")
        creds = encrypt_secret(json.dumps({"access_key_id": "A", "secret_access_key": "B"}))
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Active storage",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "active-bucket"},
            credentials_encrypted=creds,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=timezone.now(),
        )
        sync_legacy_storage_backend_from_cloud_bucket(
            OrganizationCloudBucket.objects.get(organization=self.org, is_active_storage=True)
        )

        res = self.client.post(
            f"/api/organizations/{self.org.id}/cloud-buckets/",
            {
                "name": "Secondary storage",
                "provider": "aws_s3",
                "config": {"region": "us-west-2", "bucket": "other-bucket"},
                "credentials": {"access_key_id": "A", "secret_access_key": "B"},
                "allow_storage": True,
                "allow_intake": False,
                "is_active_storage": False,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 201, res.content)
        legacy = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertEqual(legacy.config["bucket"], "active-bucket")

    @patch("processor.views_cloud_buckets.test_cloud_bucket_roles")
    def test_patch_intake_bucket_preserves_legacy_active_storage(self, mock_test):
        mock_test.return_value = (True, "ok")
        active_creds = encrypt_secret(json.dumps({"access_key_id": "A", "secret_access_key": "B"}))
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Active storage",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "active-bucket"},
            credentials_encrypted=active_creds,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=timezone.now(),
        )
        import_row = OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Import",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "import-bucket", "prefix": "old/"},
            credentials_encrypted=active_creds,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=timezone.now(),
        )
        sync_legacy_storage_backend_from_cloud_bucket(
            OrganizationCloudBucket.objects.get(organization=self.org, is_active_storage=True)
        )

        res = self.client.patch(
            f"/api/organizations/{self.org.id}/cloud-buckets/{import_row.id}/",
            {
                "name": "Import updated",
                "config": {"region": "us-east-1", "bucket": "import-bucket", "prefix": "new/"},
                "allow_storage": False,
                "allow_intake": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        legacy = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertEqual(legacy.config["bucket"], "active-bucket")

    def test_intake_list_legacy_endpoint_includes_migrated_import_buckets(self):
        creds = encrypt_secret(json.dumps({"access_key_id": "A", "secret_access_key": "B"}))
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Import only",
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "import-bucket"},
            credentials_encrypted=creds,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=timezone.now(),
        )
        res = self.client.get(f"/api/organizations/{self.org.id}/intake-buckets/")
        self.assertEqual(res.status_code, 200, res.content)
        self.assertEqual(len(res.json()["results"]), 1)
