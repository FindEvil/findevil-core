"""Unit tests for ingest download hashing primitives (#538)."""

from __future__ import annotations

import hashlib
import os
import tempfile
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.storage_backends.download_hashes import HashingWriteThrough, StreamingDownloadHashes
from processor.storage_backends.resolver import ResolvedStorage
from processor.storage_backends.s3_client import download_object_to_fileobj
from processor.storage_backends.upload import download_resolved_object


class HashingWriteThroughTests(TestCase):
    def test_known_bytes_match_hashlib(self):
        payload = (b"find-evil-ingest-" * 4096) + b"\x00\xff"

        fd, dest_path = tempfile.mkstemp()
        os.close(fd)
        try:
            writer = HashingWriteThrough(dest_path)
            try:
                writer.write(payload[:1000])
                writer.write(payload[1000:])
                digests = writer.digests()
            finally:
                writer.close()

            self.assertEqual(digests.size_bytes, len(payload))
            self.assertEqual(digests.md5_hex, hashlib.md5(payload).hexdigest())
            self.assertEqual(digests.sha256_hex, hashlib.sha256(payload).hexdigest())
            with open(dest_path, "rb") as handle:
                self.assertEqual(handle.read(), payload)
        finally:
            os.unlink(dest_path)

    def test_download_object_to_fileobj_streams_through_hasher(self):
        known = b"azure-s3-adapter-stream-test" * 5000
        fd, dest_path = tempfile.mkstemp()
        os.close(fd)

        def fake_download_fileobj(bucket, key, fileobj, Callback=None, **kwargs):
            self.assertEqual(bucket, "evidence")
            self.assertEqual(key, "org/ws/compressed/large.zip")
            fileobj.write(known)
            if Callback:
                Callback(len(known))

        client = MagicMock()
        client.download_fileobj.side_effect = fake_download_fileobj
        client.head_object.return_value = {"ContentLength": len(known)}

        try:
            writer = HashingWriteThrough(dest_path)
            try:
                download_object_to_fileobj(
                    client,
                    bucket="evidence",
                    object_key="org/ws/compressed/large.zip",
                    fileobj=writer,
                )
                digests = writer.digests()
            finally:
                writer.close()

            self.assertEqual(digests.md5_hex, hashlib.md5(known).hexdigest())
            self.assertEqual(digests.sha256_hex, hashlib.sha256(known).hexdigest())
        finally:
            os.unlink(dest_path)

    @patch("processor.storage_backends.upload.build_object_client")
    @patch("processor.storage_backends.upload.get_bucket_name")
    def test_download_resolved_object_uses_production_hasher(self, mock_bucket, mock_build_client):
        known = b"presigned-finalize-path" * 8000
        mock_bucket.return_value = "fabrikam-evidence"

        def fake_download_fileobj(bucket, key, fileobj, Callback=None, **kwargs):
            fileobj.write(known)
            if Callback:
                Callback(len(known))

        client = MagicMock()
        client.download_fileobj.side_effect = fake_download_fileobj
        client.head_object.return_value = {"ContentLength": len(known)}
        mock_build_client.return_value = client

        fd, dest_path = tempfile.mkstemp()
        os.close(fd)
        try:
            resolved = ResolvedStorage(
                provider="azure_blob",
                config={"container": "evidence", "account_name": "fabrikamstore"},
                credentials={"account_key": "z"},
                storage_provider="platform",
            )
            digests = download_resolved_object(resolved, "intake/obj.zip", dest_path)
            self.assertIsInstance(digests, StreamingDownloadHashes)
            self.assertEqual(digests.md5_hex, hashlib.md5(known).hexdigest())
            self.assertEqual(digests.sha256_hex, hashlib.sha256(known).hexdigest())
            mock_build_client.assert_called_once()
            client.download_fileobj.assert_called_once()
        finally:
            os.unlink(dest_path)


class AzureDownloadFileobjTests(TestCase):
    @patch("processor.storage_backends.azure_blob_client.build_blob_service_client")
    def test_azure_download_fileobj_hashes_known_stream(self, mock_service):
        from processor.storage_backends.azure_blob_client import AzureBlobS3Adapter

        payload = b"contoso-evidence-chunked" * 3000
        chunk_size = 4096
        chunks = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]

        downloader = MagicMock()
        downloader.chunks.return_value = iter(chunks)

        blob_client = MagicMock()
        blob_client.download_blob.return_value = downloader

        container = MagicMock()
        container.get_blob_client.return_value = blob_client
        service = MagicMock()
        service.get_container_client.return_value = container
        mock_service.return_value = service

        adapter = AzureBlobS3Adapter(
            service,
            container_name="evidence",
            account_name="fabrikamstore",
            credential={"account_key": "z"},
        )

        fd, dest_path = tempfile.mkstemp()
        os.close(fd)
        progress: list[int] = []

        try:
            writer = HashingWriteThrough(dest_path)
            try:
                adapter.download_fileobj(
                    "evidence",
                    "find-evil/compressed.zip",
                    writer,
                    Callback=progress.append,
                )
                digests = writer.digests()
            finally:
                writer.close()

            self.assertEqual(sum(progress), len(payload))
            self.assertEqual(digests.md5_hex, hashlib.md5(payload).hexdigest())
            self.assertEqual(digests.sha256_hex, hashlib.sha256(payload).hexdigest())
            downloader.readall.assert_not_called()
        finally:
            os.unlink(dest_path)
