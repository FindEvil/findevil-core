"""Base class and registry for organization storage backends."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import Any

from ..models import OrganizationStorageBackend

logger = logging.getLogger(__name__)


class StorageBackendBase(ABC):
    """Probe cloud object storage with provider-specific credentials."""

    provider: str = ""

    def __init__(self, config: dict[str, Any], credentials: dict[str, str]):
        self.config = config or {}
        self.credentials = credentials or {}

    @abstractmethod
    def test_connection(self) -> tuple[bool, str]:
        """Return (ok, detail_or_error)."""

    def upload_file(self, local_path: str, object_key: str) -> tuple[bool, str]:
        """Upload a local file to the configured bucket."""
        from .upload import upload_local_file

        return upload_local_file(
            self.provider,
            self.config,
            self.credentials,
            local_path,
            object_key,
        )


def test_storage_connection(
    provider: str, config: dict[str, Any], credentials: dict[str, str]
) -> tuple[bool, str]:
    if provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
        from .aws_s3 import AwsS3StorageBackend

        return AwsS3StorageBackend(config, credentials).test_connection()
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        from .azure_blob import AzureBlobStorageBackend

        return AzureBlobStorageBackend(config, credentials).test_connection()
    if provider == OrganizationStorageBackend.PROVIDER_GCP_GCS:
        from .gcp_gcs import GcpGcsStorageBackend

        return GcpGcsStorageBackend(config, credentials).test_connection()
    if provider == OrganizationStorageBackend.PROVIDER_ORACLE_OSS:
        from .oracle_oss import OracleOssStorageBackend

        return OracleOssStorageBackend(config, credentials).test_connection()
    return False, f"Unknown storage provider: {provider}"
