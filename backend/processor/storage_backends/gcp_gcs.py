"""Google Cloud Storage via S3 interoperability HMAC keys (boto3)."""

from __future__ import annotations

import logging
from typing import Any

from ..models import OrganizationStorageBackend
from .base import StorageBackendBase

logger = logging.getLogger(__name__)


class GcpGcsStorageBackend(StorageBackendBase):
    """Verify read/write access to a GCS bucket via S3 interoperability."""

    provider = OrganizationStorageBackend.PROVIDER_GCP_GCS

    def test_connection(self) -> tuple[bool, str]:
        bucket = (self.config.get("bucket") or "").strip()
        access_key = (self.credentials.get("access_key_id") or "").strip()
        secret_key = (self.credentials.get("secret_access_key") or "").strip()

        if not bucket or not access_key or not secret_key:
            return (
                False,
                "bucket, access_key_id, and secret_access_key are required.",
            )

        try:
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError:
            return False, "boto3 is not installed on the server."

        try:
            from .s3_client import app_storage_prefix, build_s3_client

            client = build_s3_client(self.provider, self.config, self.credentials)
            client.head_bucket(Bucket=bucket)
            list_kwargs: dict[str, Any] = {
                "Bucket": bucket,
                "MaxKeys": 1,
                "Prefix": app_storage_prefix(),
            }
            client.list_objects_v2(**list_kwargs)
            return (
                True,
                f"Successfully connected to GCS bucket '{bucket}'.",
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            msg = e.response.get("Error", {}).get("Message", str(e))
            logger.warning("GCS connection test failed (%s): %s", code, msg)
            return False, f"GCS connection failed: {msg or code or str(e)}"
        except (BotoCoreError, ValueError) as e:
            logger.warning("GCS connection test failed: %s", e)
            return False, f"GCS connection failed: {e}"
