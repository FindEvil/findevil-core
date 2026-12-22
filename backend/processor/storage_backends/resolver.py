"""Resolve organization storage backends from persisted configuration."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from ..integration_crypto import decrypt_secret
from ..models import Organization, OrganizationCloudBucket, OrganizationStorageBackend
from .aws_s3 import AwsS3StorageBackend
from .azure_blob import AzureBlobStorageBackend
from .base import StorageBackendBase
from .gcp_gcs import GcpGcsStorageBackend
from .oracle_oss import OracleOssStorageBackend
from .platform import get_platform_storage_config, platform_storage_configured
from .s3_client import sanitize_user_storage_config

logger = logging.getLogger(__name__)


class StorageNotConfiguredError(RuntimeError):
    pass


@dataclass(frozen=True)
class ResolvedStorage:
    provider: str
    config: dict[str, Any]
    credentials: dict[str, str]
    storage_provider: str  # "platform" | "customer"
    storage_record: OrganizationStorageBackend | None = None
    cloud_bucket: Any | None = None

    @property
    def bucket(self) -> str:
        from .s3_client import get_bucket_name

        try:
            return get_bucket_name(self.provider, self.config)
        except ValueError:
            return ""


def resolve_storage_for_organization(org: Organization) -> ResolvedStorage:
    """
    Resolve effective storage for an org: verified BYOB else platform bucket.

    Raises StorageNotConfiguredError when neither is available.
    """
    from .cloud_buckets import (
        active_storage_bucket_for_organization,
        ensure_cloud_bucket_from_legacy_storage,
        resolved_storage_from_cloud_bucket,
    )

    bucket = active_storage_bucket_for_organization(org)
    if bucket is None:
        ensure_cloud_bucket_from_legacy_storage(org)
        bucket = active_storage_bucket_for_organization(org)

    if bucket is not None:
        try:
            return resolved_storage_from_cloud_bucket(bucket)
        except (ValueError, json.JSONDecodeError) as exc:
            logger.warning("Could not decrypt cloud bucket credentials for org %s: %s", org.id, exc)
            raise StorageNotConfiguredError("Customer storage credentials are invalid.") from exc

    try:
        record = OrganizationStorageBackend.objects.get(organization=org)
    except OrganizationStorageBackend.DoesNotExist:
        record = None

    if record is not None and record.verified_at is not None:
        try:
            credentials = json.loads(decrypt_secret(record.credentials_encrypted))
        except (ValueError, json.JSONDecodeError) as exc:
            logger.warning("Could not decrypt storage credentials for org %s: %s", org.id, exc)
            raise StorageNotConfiguredError("Customer storage credentials are invalid.") from exc
        return ResolvedStorage(
            provider=record.provider,
            config=sanitize_user_storage_config(dict(record.config or {})),
            credentials=credentials,
            storage_provider=Organization.STORAGE_BACKEND_CUSTOMER,
            storage_record=record,
        )

    if platform_storage_configured():
        provider, config, credentials = get_platform_storage_config()
        return ResolvedStorage(
            provider=provider,
            config=config,
            credentials=credentials,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
            storage_record=None,
        )

    raise StorageNotConfiguredError(
        "No verified customer storage or platform storage configuration found."
    )


def get_storage_backend_for_organization(
    org: Organization,
) -> StorageBackendBase | None:
    """Return a storage backend instance for the org, or None if not configured."""
    try:
        record = OrganizationStorageBackend.objects.get(organization=org)
    except OrganizationStorageBackend.DoesNotExist:
        return None

    try:
        credentials = json.loads(decrypt_secret(record.credentials_encrypted))
    except (ValueError, json.JSONDecodeError) as exc:
        logger.warning("Could not decrypt storage credentials for org %s: %s", org.id, exc)
        return None

    config = sanitize_user_storage_config(record.config or {})
    if record.provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
        return AwsS3StorageBackend(config, credentials)
    if record.provider == OrganizationStorageBackend.PROVIDER_ORACLE_OSS:
        return OracleOssStorageBackend(config, credentials)
    if record.provider == OrganizationStorageBackend.PROVIDER_GCP_GCS:
        return GcpGcsStorageBackend(config, credentials)
    if record.provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        return AzureBlobStorageBackend(config, credentials)
    logger.warning("Unsupported storage provider for org %s: %s", org.id, record.provider)
    return None


def get_storage_record_for_organization(
    org: Organization,
) -> tuple[OrganizationCloudBucket | OrganizationStorageBackend, dict[str, str]] | None:
    """Return (storage-capable bucket record, decrypted credentials) for upload helpers."""
    from .cloud_buckets import (
        active_storage_bucket_for_organization,
        decrypt_cloud_bucket_credentials,
        ensure_cloud_bucket_from_legacy_storage,
    )

    bucket = active_storage_bucket_for_organization(org)
    if bucket is None:
        ensure_cloud_bucket_from_legacy_storage(org)
        bucket = active_storage_bucket_for_organization(org)
    if bucket is not None:
        try:
            return bucket, decrypt_cloud_bucket_credentials(bucket)
        except (ValueError, json.JSONDecodeError) as exc:
            logger.warning("Could not decrypt cloud bucket credentials for org %s: %s", org.id, exc)
            return None

    try:
        record = OrganizationStorageBackend.objects.get(organization=org)
    except OrganizationStorageBackend.DoesNotExist:
        return None

    try:
        credentials = json.loads(decrypt_secret(record.credentials_encrypted))
    except (ValueError, json.JSONDecodeError) as exc:
        logger.warning("Could not decrypt storage credentials for org %s: %s", org.id, exc)
        return None

    return record, credentials
