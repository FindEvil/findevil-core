"""Unit tests for Oracle Object Storage backend."""

import sys
from types import ModuleType
from unittest.mock import MagicMock

from django.test import TestCase

from processor.storage_backends.oracle_oss import (
    OracleOssStorageBackend,
    build_oci_s3_endpoint,
)
from processor.storage_backends.oracle_regions import is_valid_oci_region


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


class BuildOciS3EndpointTests(TestCase):
    def test_builds_compat_endpoint_url(self):
        url = build_oci_s3_endpoint("myns", "us-phoenix-1")
        self.assertEqual(
            url,
            "https://myns.compat.objectstorage.us-phoenix-1.oraclecloud.com",
        )


class OracleRegionValidationTests(TestCase):
    def test_valid_region(self):
        self.assertTrue(is_valid_oci_region("us-phoenix-1"))

    def test_invalid_region(self):
        self.assertFalse(is_valid_oci_region("not-a-region"))


class OracleOssStorageBackendTests(TestCase):
    def test_missing_required_fields(self):
        backend = OracleOssStorageBackend(
            {"namespace": "", "region": "us-phoenix-1", "bucket": "b"},
            {"access_key": "a", "secret_key": "s"},
        )
        ok, msg = backend.test_connection()
        self.assertFalse(ok)
        self.assertIn("required", msg)

    def test_invalid_region(self):
        backend = OracleOssStorageBackend(
            {
                "namespace": "ns",
                "region": "invalid-region",
                "bucket": "b",
            },
            {"access_key": "a", "secret_key": "s"},
        )
        ok, msg = backend.test_connection()
        self.assertFalse(ok)
        self.assertIn("Invalid OCI region", msg)

    def test_successful_connection(self):
        mock_client = MagicMock()
        _install_fake_boto3(mock_client)
        fake_boto3 = sys.modules["boto3"]
        try:
            backend = OracleOssStorageBackend(
                {
                    "namespace": "myns",
                    "region": "us-phoenix-1",
                    "bucket": "forensics",
                    "prefix": "cases",
                },
                {"access_key": "key", "secret_key": "secret"},
            )
            ok, msg = backend.test_connection()

            self.assertTrue(ok)
            self.assertIn("forensics", msg)
            fake_boto3.client.assert_called_once_with(
                "s3",
                endpoint_url="https://myns.compat.objectstorage.us-phoenix-1.oraclecloud.com",
                region_name="us-phoenix-1",
                aws_access_key_id="key",
                aws_secret_access_key="secret",
            )
            mock_client.head_bucket.assert_called_once_with(Bucket="forensics")
            mock_client.list_objects_v2.assert_called_once_with(
                Bucket="forensics",
                MaxKeys=1,
                Prefix="find-evil/",
            )
        finally:
            _remove_fake_boto3()

    def test_client_error_returns_failure(self):
        mock_client = MagicMock()
        mock_client.head_bucket.side_effect = _FakeClientError(
            {"Error": {"Code": "403", "Message": "Not authorized"}},
            "HeadBucket",
        )
        _install_fake_boto3(mock_client)
        try:
            backend = OracleOssStorageBackend(
                {
                    "namespace": "myns",
                    "region": "us-phoenix-1",
                    "bucket": "forensics",
                },
                {"access_key": "key", "secret_key": "secret"},
            )
            ok, msg = backend.test_connection()
        finally:
            _remove_fake_boto3()

        self.assertFalse(ok)
        self.assertIn("Not authorized", msg)
