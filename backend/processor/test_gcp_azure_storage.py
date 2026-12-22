"""Tests for GCS and Azure Blob evidence storage backends."""

from __future__ import annotations

import sys
from types import ModuleType
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import Organization, OrganizationStorageBackend, UserProfile
from processor.storage_backends.base import test_storage_connection
from processor.storage_backends.s3_client import (
    build_s3_client,
    get_bucket_name,
    sanitize_user_storage_config,
)

User = get_user_model()


class GcpAzureStorageBackendTests(TestCase):
    def test_gcp_test_connection_routes_to_backend(self):
        ok, msg = test_storage_connection(
            OrganizationStorageBackend.PROVIDER_GCP_GCS,
            {"bucket": "example-gcs"},
            {},
        )
        self.assertFalse(ok)
        self.assertNotIn("coming soon", msg.lower())
        self.assertIn("required", msg.lower())

    def test_azure_test_connection_routes_to_backend(self):
        ok, msg = test_storage_connection(
            OrganizationStorageBackend.PROVIDER_AZURE_BLOB,
            {"account_name": "fabrikamstore", "container": "evidence"},
            {},
        )
        self.assertFalse(ok)
        self.assertNotIn("coming soon", msg.lower())
        self.assertIn("required", msg.lower())

    def test_azure_get_bucket_name_uses_container(self):
        self.assertEqual(
            get_bucket_name(
                OrganizationStorageBackend.PROVIDER_AZURE_BLOB,
                {"account_name": "acct", "container": "evidence"},
            ),
            "evidence",
        )

    def test_sanitize_strips_endpoint_url(self):
        cleaned = sanitize_user_storage_config(
            {
                "bucket": "b",
                "endpoint_url": "http://127.0.0.1",
            }
        )
        self.assertNotIn("endpoint_url", cleaned)

    def test_gcp_build_s3_client_uses_interop_endpoint(self):
        fake_boto3 = ModuleType("boto3")
        fake_boto3.client = MagicMock()
        with patch.dict(sys.modules, {"boto3": fake_boto3}):
            build_s3_client(
                OrganizationStorageBackend.PROVIDER_GCP_GCS,
                {"region": "auto", "bucket": "example-gcs"},
                {"access_key_id": "a", "secret_access_key": "b"},
            )
            kwargs = fake_boto3.client.call_args.kwargs
            self.assertEqual(kwargs.get("endpoint_url"), "https://storage.googleapis.com")

    def test_build_s3_client_rejects_azure_blob(self):
        with self.assertRaises(ValueError) as ctx:
            build_s3_client(
                OrganizationStorageBackend.PROVIDER_AZURE_BLOB,
                {"account_name": "fabrikamstore", "container": "evidence"},
                {"account_key": "fake-key"},
            )
        self.assertIn("does not use the S3 API", str(ctx.exception))

    @patch("processor.storage_backends.azure_blob_client.build_azure_blob_object_client")
    def test_azure_test_connection_success_without_boto3(self, mock_build):
        adapter = MagicMock()
        mock_build.return_value = adapter
        backend_cls = __import__(
            "processor.storage_backends.azure_blob",
            fromlist=["AzureBlobStorageBackend"],
        ).AzureBlobStorageBackend
        fake_boto3 = ModuleType("boto3")
        fake_boto3.client = MagicMock()
        with patch.dict(sys.modules, {"boto3": fake_boto3}):
            ok, _msg = backend_cls(
                {"account_name": "fabrikamstore", "container": "evidence"},
                {"account_key": "fake-key"},
            ).test_connection()
        self.assertTrue(ok)
        adapter.head_bucket.assert_called_once()
        adapter.list_objects_v2.assert_called_once()
        fake_boto3.client.assert_not_called()

    @patch("processor.storage_backends.s3_client.build_s3_client")
    def test_gcp_test_connection_success(self, mock_build):
        client = MagicMock()
        mock_build.return_value = client
        backend_cls = __import__(
            "processor.storage_backends.gcp_gcs",
            fromlist=["GcpGcsStorageBackend"],
        ).GcpGcsStorageBackend
        ok, msg = backend_cls(
            {"bucket": "example-gcs"},
            {"access_key_id": "a", "secret_access_key": "b"},
        ).test_connection()
        self.assertTrue(ok)
        client.head_bucket.assert_called_once_with(Bucket="example-gcs")


class GcpAzureStorageApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="gcp_azure_tester", password="testpass")
        self.client.force_authenticate(user=self.user)
        self.org = Organization.objects.create(name="Gcp Azure Org", folder_path="Gcp_Azure_Org")
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_put_gcp_saves_after_live_test(self, mock_test):
        mock_test.return_value = (True, "ok")
        payload = {
            "provider": "gcp_gcs",
            "config": {"bucket": "example-gcs", "region": "auto"},
            "credentials": {
                "access_key_id": "GOOGTEST",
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
        self.assertEqual(backend.provider, "gcp_gcs")

    @patch("processor.views_storage.test_cloud_bucket_roles")
    def test_put_azure_saves_after_live_test(self, mock_test):
        mock_test.return_value = (True, "ok")
        payload = {
            "provider": "azure_blob",
            "config": {"account_name": "fabrikamstore", "container": "evidence"},
            "credentials": {"account_key": "fake-account-key"},
        }
        res = self.client.put(
            f"/api/organizations/{self.org.id}/storage/",
            payload,
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        backend = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertEqual(backend.provider, "azure_blob")

    def test_azure_rejects_invalid_account_name(self):
        res = self.client.post(
            f"/api/organizations/{self.org.id}/storage/test/",
            {
                "provider": "azure_blob",
                "config": {
                    "account_name": "INVALID_NAME",
                    "container": "evidence",
                },
                "credentials": {"account_key": "z"},
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400, res.content)
        self.assertFalse(res.json()["ok"])


class VelociraptorGcpAzureUploadTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Velo Org", folder_path="Velo_Org")

    def test_verified_gcp_uses_customer_bucket(self):
        from processor.edr_connectors.velociraptor.import_storage import (
            KIND_CUSTOMER,
            resolve_import_destination,
        )

        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_GCP_GCS,
            config={"bucket": "gcs-bucket", "region": "auto"},
            credentials_encrypted=encrypt_secret('{"access_key_id":"a","secret_access_key":"b"}'),
            verified_at=timezone.now(),
        )
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_CUSTOMER)
        self.assertEqual(dest.bucket, "gcs-bucket")

    def test_verified_azure_uses_customer_bucket(self):
        from processor.edr_connectors.velociraptor.import_storage import (
            KIND_CUSTOMER,
            resolve_import_destination,
        )

        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider=OrganizationStorageBackend.PROVIDER_AZURE_BLOB,
            config={"account_name": "fabrikamstore", "container": "evidence"},
            credentials_encrypted=encrypt_secret('{"account_key":"z"}'),
            verified_at=timezone.now(),
        )
        dest = resolve_import_destination(self.org)
        self.assertEqual(dest.kind, KIND_CUSTOMER)
        self.assertEqual(dest.bucket, "evidence")
