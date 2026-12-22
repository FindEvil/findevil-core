"""Tests for Azure Blob native client adapter."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone as django_timezone
from rest_framework.test import APIClient

from processor.integration_crypto import encrypt_secret
from processor.models import Organization, OrganizationCloudBucket, System, UserProfile
from processor.storage_backends.azure_blob_client import AzureBlobS3Adapter, _AzureStreamingBody
from processor.storage_backends.upload import presigned_put_upload_headers

User = get_user_model()


class AzureStreamingBodyTests(TestCase):
    def test_streaming_body_uses_chunks_not_readall(self):
        chunk_a = b"a" * 512
        chunk_b = b"b" * 512
        downloader = MagicMock()
        downloader.chunks.return_value = iter([chunk_a, chunk_b])
        downloader.readall = MagicMock(side_effect=AssertionError("readall must not be called"))

        body = _AzureStreamingBody(downloader)
        first = body.read(400)
        second = body.read(400)
        third = body.read(400)

        self.assertEqual(len(first), 400)
        self.assertEqual(len(second), 400)
        self.assertGreater(len(third), 0)
        self.assertEqual(first, chunk_a[:400])
        downloader.readall.assert_not_called()
        downloader.chunks.assert_called_once()

    @patch("processor.storage_backends.azure_blob_client.build_blob_service_client")
    def test_get_object_wraps_chunks_without_readall(self, mock_service):
        container = MagicMock()
        blob_client = MagicMock()
        container.get_blob_client.return_value = blob_client
        blob_client.get_blob_properties.return_value = SimpleNamespace(size=2048, etag="etag1")

        downloader = MagicMock()
        downloader.chunks.return_value = iter([b"x" * 1024, b"y" * 1024])
        downloader.readall = MagicMock(side_effect=AssertionError("readall must not be called"))
        blob_client.download_blob.return_value = downloader

        service = MagicMock()
        service.get_container_client.return_value = container
        mock_service.return_value = service

        adapter = AzureBlobS3Adapter(
            service,
            container_name="evidence",
            account_name="fabrikamstore",
            credential={"account_key": "z"},
        )
        response = adapter.get_object(Key="find-evil/collection.zip")
        body = response["Body"]
        self.assertEqual(response["ContentLength"], 2048)
        data = body.read(1024)
        self.assertEqual(len(data), 1024)
        downloader.readall.assert_not_called()


class AzureListDelimiterTests(TestCase):
    def test_list_objects_v2_returns_common_prefixes(self):
        from azure.storage.blob import BlobPrefix

        container = MagicMock()
        prefix_item = BlobPrefix(prefix="intake/sub/")
        blob_item = SimpleNamespace(
            name="intake/sub/file.zip",
            size=10,
            etag='"abc"',
            last_modified=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )

        class FakePager:
            continuation_token = "token-2"

            def __init__(self) -> None:
                self._sent = False

            def __iter__(self):
                return self

            def __next__(self):
                if self._sent:
                    raise StopIteration
                self._sent = True
                return [prefix_item, blob_item]

        container.walk_blobs.return_value.by_page.return_value = FakePager()
        service = MagicMock()
        service.get_container_client.return_value = container

        adapter = AzureBlobS3Adapter(
            service,
            container_name="evidence",
            account_name="fabrikamstore",
            credential={"account_key": "z"},
        )
        result = adapter.list_objects_v2(
            Prefix="intake/",
            Delimiter="/",
            MaxKeys=10,
        )

        container.walk_blobs.assert_called_once_with(
            name_starts_with="intake/",
            results_per_page=10,
            delimiter="/",
        )
        container.list_blobs.assert_not_called()
        self.assertEqual(result["CommonPrefixes"], [{"Prefix": "intake/sub/"}])
        self.assertEqual(len(result["Contents"]), 1)
        self.assertEqual(result["Contents"][0]["Key"], "intake/sub/file.zip")
        self.assertTrue(result["IsTruncated"])
        self.assertEqual(result["NextContinuationToken"], "token-2")


class AzureListDelimiterSdkTests(TestCase):
    """Exercise delimiter listing against the real azure-storage-blob client stack."""

    def test_list_objects_v2_delimiter_uses_walk_blobs_not_flat_list(self):
        from azure.core.exceptions import AzureError
        from azure.storage.blob import BlobServiceClient, ContainerClient

        account_key = "ZHVtbXlrZXlkdW1teWtleWR1bW15a2V5ZHVtbXlrZXlkdW1teWtleWR1bW15a2V5ZHVtbXlrZXk="
        flat_raises = False
        try:
            flat_pager = ContainerClient(
                "https://fake.blob.core.windows.net",
                "evidence",
                credential=account_key,
            ).list_blobs(name_starts_with="p/", delimiter="/")
            next(iter(flat_pager.by_page()))
        except TypeError:
            flat_raises = True
        self.assertTrue(
            flat_raises,
            "azure-storage-blob flat list_blobs must reject delimiter (regression guard)",
        )
        account_name = "fake"
        account_url = f"https://{account_name}.blob.core.windows.net"
        service = BlobServiceClient(account_url=account_url, credential=account_key)
        adapter = AzureBlobS3Adapter(
            service,
            container_name="evidence",
            account_name=account_name,
            credential={"account_key": account_key},
        )

        with self.assertRaises(AzureError) as caught:
            adapter.list_objects_v2(Prefix="intake/", Delimiter="/", MaxKeys=5)
        self.assertNotIsInstance(caught.exception, TypeError)


class AzurePresignHeaderTests(TestCase):
    def test_presigned_put_upload_headers_azure_only(self):
        azure = presigned_put_upload_headers("azure_blob", "application/zip")
        self.assertEqual(
            azure,
            {"Content-Type": "application/zip", "x-ms-blob-type": "BlockBlob"},
        )
        aws = presigned_put_upload_headers("aws_s3", "application/zip")
        self.assertEqual(aws, {"Content-Type": "application/zip"})


class AzurePresignApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="azure_presign", password="testpass")
        self.org = Organization.objects.create(
            name="Azure Presign Org",
            folder_path="Azure_Presign_Org",
            storage_used_bytes=0,
        )
        profile, _ = UserProfile.get_or_create_for_user(self.user)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        self.system = System.objects.create(
            organization=self.org,
            name="WS-01",
            folder_path="WS-01",
        )
        self.client.force_authenticate(user=self.user)
        creds = encrypt_secret('{"account_key":"fake-key"}')
        OrganizationCloudBucket.objects.create(
            organization=self.org,
            name="Azure evidence",
            provider="azure_blob",
            config={"account_name": "fabrikamstore", "container": "evidence"},
            credentials_encrypted=creds,
            allow_storage=True,
            allow_intake=False,
            is_active_storage=True,
            verified_at=django_timezone.now(),
        )

    @patch("processor.storage_backends.upload.build_object_client")
    def test_system_upload_presign_includes_block_blob_header(self, mock_build):
        adapter = MagicMock()
        adapter.generate_presigned_url.return_value = "https://fab.example/evidence/blob?sas"
        mock_build.return_value = adapter

        res = self.client.post(
            f"/api/systems/{self.system.id}/uploads/presign/",
            {
                "filename": "large.zip",
                "content_type": "application/zip",
                "size_bytes": 3 * 1024**3,
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        headers = res.json()["headers"]
        self.assertEqual(headers["Content-Type"], "application/zip")
        self.assertEqual(headers["x-ms-blob-type"], "BlockBlob")
