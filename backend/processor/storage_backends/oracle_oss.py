"""Oracle Cloud Infrastructure Object Storage backend (S3-compatible API)."""

from __future__ import annotations

import logging
import re
from typing import Any

from ..models import OrganizationStorageBackend
from .base import StorageBackendBase
from .oracle_regions import is_valid_oci_region

logger = logging.getLogger(__name__)

# OCI namespace is a single DNS label; reject URL delimiters that break host parsing.
_OCI_NAMESPACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,126}$")


def is_valid_oci_namespace(namespace: str) -> bool:
    """Return True when namespace is a safe OCI Object Storage namespace token."""
    return bool(namespace and _OCI_NAMESPACE_RE.fullmatch(namespace.strip()))


def build_oci_s3_endpoint(namespace: str, region: str) -> str:
    """Return the S3-compatible Object Storage endpoint URL."""
    ns = (namespace or "").strip()
    if not is_valid_oci_namespace(ns):
        raise ValueError(f"Invalid OCI namespace: {namespace!r}")
    return f"https://{ns}.compat.objectstorage.{region}.oraclecloud.com"


class OracleOssStorageBackend(StorageBackendBase):
    """Verify read access to an OCI Object Storage bucket via S3-compatible API."""

    provider = OrganizationStorageBackend.PROVIDER_ORACLE_OSS

    def test_connection(self) -> tuple[bool, str]:
        namespace = (self.config.get("namespace") or "").strip()
        region = (self.config.get("region") or "").strip()
        bucket = (self.config.get("bucket") or "").strip()
        access_key = (self.credentials.get("access_key") or "").strip()
        secret_key = (self.credentials.get("secret_key") or "").strip()

        if not namespace or not region or not bucket or not access_key or not secret_key:
            return (
                False,
                "namespace, region, bucket, access_key, and secret_key are required.",
            )

        if not is_valid_oci_region(region):
            return False, f"Invalid OCI region: {region}. Choose a region from the list."
        if not is_valid_oci_namespace(namespace):
            return (
                False,
                "Invalid OCI namespace. Use only letters, digits, hyphens, and underscores.",
            )

        try:
            import boto3
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError:
            return False, "boto3 is not installed on the server."

        endpoint_url = build_oci_s3_endpoint(namespace, region)

        try:
            client = boto3.client(
                "s3",
                endpoint_url=endpoint_url,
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
            return (
                True,
                f"Successfully connected to OCI bucket '{bucket}' in {region}.",
            )
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            msg = e.response.get("Error", {}).get("Message", str(e))
            logger.warning("OCI Object Storage connection test failed (%s): %s", code, msg)
            return False, f"OCI Object Storage connection failed: {msg or code or str(e)}"
        except BotoCoreError as e:
            logger.warning("OCI Object Storage connection test failed: %s", e)
            return False, f"OCI Object Storage connection failed: {e}"
