"""Unit tests for shared S3 upload helpers."""

import sys
import tempfile
from types import ModuleType
from unittest.mock import MagicMock

from django.test import TestCase

from processor.models import OrganizationStorageBackend
from processor.storage_backends.s3_client import (
    build_s3_client,
    get_bucket_name,
)
from processor.storage_backends.upload import upload_local_file


class _FakeClientError(Exception):
    def __init__(self, response, operation_name):
        super().__init__(response)
        self.response = response
        self.operation_name = operation_name


def _install_fake_boto3(mock_client: MagicMock) -> None:
    fake_boto3 = ModuleType("boto3")
    fake_boto3.client = MagicMock(return_value=mock_client)

    fake_botocore_exceptions = ModuleType("botocore.exceptions")
    fake_botocore_exceptions.ClientError = _FakeClientError
    fake_botocore_exceptions.BotoCoreError = Exception

    fake_botocore = ModuleType("botocore")
    fake_botocore.exceptions = fake_botocore_exceptions

    sys.modules["boto3"] = fake_boto3
    sys.modules["botocore"] = fake_botocore
    sys.modules["botocore.exceptions"] = fake_botocore_exceptions


def _remove_fake_boto3() -> None:
    for name in ("boto3", "botocore", "botocore.exceptions"):
        sys.modules.pop(name, None)


class S3ClientHelperTests(TestCase):
    def test_get_bucket_name(self):
        self.assertEqual(get_bucket_name("aws_s3", {"bucket": "my-bucket"}), "my-bucket")

    def test_get_bucket_name_missing(self):
        with self.assertRaises(ValueError):
            get_bucket_name("aws_s3", {})

    def test_build_s3_client_aws(self):
        _install_fake_boto3(MagicMock())
        fake_boto3 = sys.modules["boto3"]
        try:
            build_s3_client(
                OrganizationStorageBackend.PROVIDER_AWS_S3,
                {"region": "us-east-1"},
                {"access_key_id": "a", "secret_access_key": "b"},
            )
            fake_boto3.client.assert_called_once_with(
                service_name="s3",
                region_name="us-east-1",
                aws_access_key_id="a",
                aws_secret_access_key="b",
            )
        finally:
            _remove_fake_boto3()

    def test_build_s3_client_oci(self):
        _install_fake_boto3(MagicMock())
        fake_boto3 = sys.modules["boto3"]
        try:
            build_s3_client(
                OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
                {"namespace": "myns", "region": "us-phoenix-1"},
                {"access_key": "a", "secret_key": "b"},
            )
            fake_boto3.client.assert_called_once_with(
                "s3",
                endpoint_url="https://myns.compat.objectstorage.us-phoenix-1.oraclecloud.com",
                region_name="us-phoenix-1",
                aws_access_key_id="a",
                aws_secret_access_key="b",
            )
        finally:
            _remove_fake_boto3()


class UploadLocalFileTests(TestCase):
    def test_upload_local_file_success(self):
        mock_client = MagicMock()
        _install_fake_boto3(mock_client)
        try:
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp.write(b"archive")
                tmp_path = tmp.name

            ok, detail = upload_local_file(
                OrganizationStorageBackend.PROVIDER_AWS_S3,
                {"region": "us-east-1", "bucket": "bucket"},
                {"access_key_id": "a", "secret_access_key": "b"},
                tmp_path,
                "Org/SYS/acquisitions/file.7z",
            )
        finally:
            _remove_fake_boto3()

        self.assertTrue(ok)
        self.assertIn("bucket", detail)
        mock_client.put_object.assert_called_once()
        kwargs = mock_client.put_object.call_args.kwargs
        self.assertEqual(kwargs["Bucket"], "bucket")
        self.assertEqual(kwargs["Key"], "Org/SYS/acquisitions/file.7z")

    def test_upload_local_file_missing_path(self):
        ok, detail = upload_local_file(
            OrganizationStorageBackend.PROVIDER_AWS_S3,
            {"region": "us-east-1", "bucket": "bucket"},
            {"access_key_id": "a", "secret_access_key": "b"},
            "/no/such/file.7z",
            "key",
        )
        self.assertFalse(ok)
        self.assertIn("not found", detail)
