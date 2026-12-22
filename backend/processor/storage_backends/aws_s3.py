"""AWS S3 storage backend."""

from __future__ import annotations

import logging
from typing import Any

from ..models import OrganizationStorageBackend
from .aws_regions import is_valid_aws_s3_region
from .base import StorageBackendBase

logger = logging.getLogger(__name__)


class AwsS3StorageBackend(StorageBackendBase):
    """Verify read/write access to an S3 bucket."""

    provider = OrganizationStorageBackend.PROVIDER_AWS_S3

    def test_connection(self) -> tuple[bool, str]:
        try:
            import boto3
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError:
            return False, "boto3 is not installed on the server."

        region = (self.config.get("region") or "").strip()
        bucket = (self.config.get("bucket") or "").strip()
        access_key = (self.credentials.get("access_key_id") or "").strip()
        secret_key = (self.credentials.get("secret_access_key") or "").strip()

        if not region or not bucket or not access_key or not secret_key:
            return False, "region, bucket, access_key_id, and secret_access_key are required."

        if not is_valid_aws_s3_region(region):
            return False, f"Invalid AWS region: {region}. Choose a region from the list."

        try:
            client = boto3.client(
                "s3",
                region_name=region,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
            )
            client.head_bucket(Bucket=bucket)
            from .s3_client import app_storage_prefix

            list_kwargs: dict[str, Any] = {
                "Bucket": bucket,
                "MaxKeys": 1,
                "Prefix": app_storage_prefix(),
            }
            client.list_objects_v2(**list_kwargs)
            return True, f"Successfully connected to S3 bucket '{bucket}' in {region}."
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            msg = e.response.get("Error", {}).get("Message", str(e))
            logger.warning("S3 connection test failed (%s): %s", code, msg)
            return False, f"S3 connection failed: {msg or code or str(e)}"
        except BotoCoreError as e:
            logger.warning("S3 connection test failed: %s", e)
            return False, f"S3 connection failed: {e}"
