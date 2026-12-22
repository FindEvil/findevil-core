"""Tests for organization storage backend API."""

from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from processor.integration_crypto import decrypt_secret
from processor.models import Organization, OrganizationStorageBackend, UserProfile
from processor.storage_backends.base import test_storage_connection

User = get_user_model()


class OrganizationStorageApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="storage_tester", password="testpass")
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(
            name="Storage Test Org", folder_path="Storage_Test_Org"
        )
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])

    def test_get_unconfigured_returns_false(self):
        res = self.client.get(f"/api/organizations/{self.org.id}/storage/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["configured"], False)

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_put_strips_user_endpoint_url(self, mock_test):
        mock_test.return_value = (True, "ok")

        payload = {
            "provider": "aws_s3",
            "config": {
                "region": "us-east-1",
                "bucket": "forensics-bucket",
                "endpoint_url": "http://169.254.169.254",
            },
            "credentials": {
                "access_key_id": "AKIATEST",
                "secret_access_key": "secret123",
            },
        }
        res = self.client.put(
            f"/api/organizations/{self.org.id}/storage/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)

        backend = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertNotIn("endpoint_url", backend.config)

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_put_s3_saves_after_live_test(self, mock_test):
        mock_test.return_value = (True, "ok")

        payload = {
            "provider": "aws_s3",
            "config": {
                "region": "us-east-1",
                "bucket": "forensics-bucket",
                "prefix": "cases/",
            },
            "credentials": {
                "access_key_id": "AKIATEST",
                "secret_access_key": "secret123",
            },
        }
        res = self.client.put(
            f"/api/organizations/{self.org.id}/storage/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        data = res.json()
        self.assertTrue(data["configured"])
        self.assertEqual(data["provider"], "aws_s3")

        backend = OrganizationStorageBackend.objects.get(organization=self.org)
        creds = decrypt_secret(backend.credentials_encrypted)
        self.assertIn("access_key_id", creds)

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_post_test_does_not_persist(self, mock_test):
        mock_test.return_value = (True, "ok")

        payload = {
            "provider": "aws_s3",
            "config": {"region": "us-east-1", "bucket": "b"},
            "credentials": {"access_key_id": "A", "secret_access_key": "B"},
        }
        res = self.client.post(
            f"/api/organizations/{self.org.id}/storage/test/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json()["ok"])
        self.assertFalse(OrganizationStorageBackend.objects.filter(organization=self.org).exists())

    def test_oracle_oss_routes_to_backend_not_stub(self):
        ok, msg = __import__(
            "processor.storage_backends.base", fromlist=["test_storage_connection"]
        ).test_storage_connection(
            "oracle_oss",
            {"namespace": "ns", "region": "us-phoenix-1", "bucket": "b"},
            {},
        )
        self.assertFalse(ok)
        self.assertNotIn("coming soon", msg.lower())
        self.assertIn("required", msg)

    def test_gcp_test_routes_to_backend_not_stub(self):
        ok, msg = test_storage_connection(
            "gcp_gcs",
            {"bucket": "b"},
            {},
        )
        self.assertFalse(ok)
        self.assertNotIn("coming soon", msg.lower())
        self.assertIn("required", msg.lower())

    def test_azure_test_routes_to_backend_not_stub(self):
        ok, msg = test_storage_connection(
            "azure_blob",
            {"account_name": "fabrikamstore", "container": "y"},
            {},
        )
        self.assertFalse(ok)
        self.assertNotIn("coming soon", msg.lower())
        self.assertIn("required", msg.lower())

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_put_oracle_oss_saves_after_live_test(self, mock_test):
        mock_test.return_value = (True, "ok")

        payload = {
            "provider": "oracle_oss",
            "config": {
                "namespace": "testnamespace",
                "region": "us-phoenix-1",
                "bucket": "forensics-bucket",
                "prefix": "cases/",
            },
            "credentials": {
                "access_key": "OCIACCESS",
                "secret_key": "secret123",
            },
        }
        res = self.client.put(
            f"/api/organizations/{self.org.id}/storage/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        data = res.json()
        self.assertTrue(data["configured"])
        self.assertEqual(data["provider"], "oracle_oss")

        backend = OrganizationStorageBackend.objects.get(organization=self.org)
        creds = decrypt_secret(backend.credentials_encrypted)
        self.assertIn("access_key", creds)

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_post_oracle_test_does_not_persist(self, mock_test):
        mock_test.return_value = (True, "ok")

        payload = {
            "provider": "oracle_oss",
            "config": {
                "namespace": "testnamespace",
                "region": "us-phoenix-1",
                "bucket": "b",
            },
            "credentials": {"access_key": "A", "secret_key": "B"},
        }
        res = self.client.post(
            f"/api/organizations/{self.org.id}/storage/test/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json()["ok"])
        self.assertFalse(OrganizationStorageBackend.objects.filter(organization=self.org).exists())

    def test_post_oracle_test_rejects_ssrf_namespace(self):
        payload = {
            "provider": "oracle_oss",
            "config": {
                "namespace": "169.254.169.254/latest/meta-data",
                "region": "us-phoenix-1",
                "bucket": "b",
            },
            "credentials": {"access_key": "A", "secret_key": "B"},
        }
        res = self.client.post(
            f"/api/organizations/{self.org.id}/storage/test/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 400, res.content)
        self.assertIn("namespace", res.json().get("error", "").lower())


class OrganizationSetupApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="setup_tester", password="testpass")
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="Setup Org", folder_path="Setup_Org")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])

    def test_patch_setup_marks_complete(self):
        res = self.client.patch(
            f"/api/organizations/{self.org.id}/setup/",
            {
                "integrations_skipped": True,
                "storage_skipped": True,
                "complete": True,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIsNotNone(data["setup_completed_at"])
        self.org.refresh_from_db()
        self.assertIsNotNone(self.org.setup_completed_at)
        self.assertTrue(self.org.setup_state.get("integrations_skipped"))
