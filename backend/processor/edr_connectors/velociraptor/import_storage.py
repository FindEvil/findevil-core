"""Where Velociraptor imported files go (AC 29a).

Never silently fall back from an unverified/unsupported customer bucket to the
platform bucket. Later downloads use the recorded provider/bucket, not today's
resolver result (AC 29).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from processor.integration_crypto import decrypt_secret
from processor.models import (
    Organization,
    OrganizationStorageBackend,
    System,
    SystemAcquisition,
)
from processor.storage_backends.platform import (
    get_platform_storage_config,
    platform_storage_configured,
)
from processor.storage_backends.resolver import ResolvedStorage, StorageNotConfiguredError
from processor.storage_backends.s3_client import (
    app_storage_prefix,
    build_object_client,
    build_object_key,
    head_object_size,
    sanitize_user_storage_config,
)
from processor.storage_backends.upload import _s3_client_for_resolved

logger = logging.getLogger(__name__)

KIND_CUSTOMER = "customer"
KIND_PLATFORM = "platform"
KIND_LOCAL = "local"

SUPPORTED_UPLOAD_PROVIDERS = frozenset(
    {
        OrganizationStorageBackend.PROVIDER_AWS_S3,
        OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
        OrganizationStorageBackend.PROVIDER_GCP_GCS,
        OrganizationStorageBackend.PROVIDER_AZURE_BLOB,
    }
)

LOCAL_NOTICE = (
    "Imported files are stored on this server only. "
    "They were not uploaded to a cloud evidence bucket."
)

UNSUPPORTED_NOTICE = (
    "This organization's cloud bucket is not ready for uploads (unverified or unsupported). "
    "Imported files stay on this server and are not copied to Find Evil's platform bucket."
)

CUSTOMER_NOTICE = "Imported files go to this organization's evidence bucket."
PLATFORM_NOTICE = "Imported files go to the platform evidence bucket."


@dataclass(frozen=True)
class ImportDestination:
    kind: str
    resolved: ResolvedStorage | None
    notice: str
    storage_provider: str
    bucket: str

    @property
    def is_local(self) -> bool:
        return self.kind == KIND_LOCAL

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "notice": self.notice,
            "storage_provider": self.storage_provider or None,
            "bucket": self.bucket or None,
            "local_only": self.is_local,
        }


def resolve_import_destination(org: Organization) -> ImportDestination:
    """Pick customer / platform / local per AC 29a. Never silent platform fallback."""
    from processor.storage_backends.cloud_buckets import (
        active_storage_bucket_for_organization,
        ensure_cloud_bucket_from_legacy_storage,
        resolved_storage_from_cloud_bucket,
    )
    from processor.storage_backends.s3_client import get_bucket_name

    bucket = active_storage_bucket_for_organization(org)
    if bucket is None:
        ensure_cloud_bucket_from_legacy_storage(org)
        bucket = active_storage_bucket_for_organization(org)

    if bucket is not None and bucket.allow_storage:
        supported = bucket.provider in SUPPORTED_UPLOAD_PROVIDERS
        if supported:
            try:
                resolved = resolved_storage_from_cloud_bucket(bucket)
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Could not decrypt cloud bucket credentials for org %s: %s", org.id, exc
                )
                return ImportDestination(
                    kind=KIND_LOCAL,
                    resolved=None,
                    notice=UNSUPPORTED_NOTICE,
                    storage_provider="",
                    bucket="",
                )
            config = resolved.config
            try:
                storage_name = get_bucket_name(bucket.provider, config)
            except ValueError:
                storage_name = ""
            return ImportDestination(
                kind=KIND_CUSTOMER,
                resolved=resolved,
                notice=CUSTOMER_NOTICE,
                storage_provider=SystemAcquisition.STORAGE_PROVIDER_CUSTOMER,
                bucket=storage_name,
            )
        return ImportDestination(
            kind=KIND_LOCAL,
            resolved=None,
            notice=UNSUPPORTED_NOTICE,
            storage_provider="",
            bucket="",
        )

    try:
        record = OrganizationStorageBackend.objects.get(organization=org)
    except OrganizationStorageBackend.DoesNotExist:
        record = None

    if record is not None:
        supported = record.provider in SUPPORTED_UPLOAD_PROVIDERS
        verified = record.verified_at is not None
        if verified and supported:
            try:
                credentials = json.loads(decrypt_secret(record.credentials_encrypted))
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning("Could not decrypt storage credentials for org %s: %s", org.id, exc)
                return ImportDestination(
                    kind=KIND_LOCAL,
                    resolved=None,
                    notice=UNSUPPORTED_NOTICE,
                    storage_provider="",
                    bucket="",
                )
            config = sanitize_user_storage_config(dict(record.config or {}))
            resolved = ResolvedStorage(
                provider=record.provider,
                config=config,
                credentials=credentials,
                storage_provider=Organization.STORAGE_BACKEND_CUSTOMER,
                storage_record=record,
            )
            try:
                legacy_bucket = get_bucket_name(record.provider, config)
            except ValueError:
                legacy_bucket = ""
            return ImportDestination(
                kind=KIND_CUSTOMER,
                resolved=resolved,
                notice=CUSTOMER_NOTICE,
                storage_provider=SystemAcquisition.STORAGE_PROVIDER_CUSTOMER,
                bucket=legacy_bucket,
            )
        return ImportDestination(
            kind=KIND_LOCAL,
            resolved=None,
            notice=UNSUPPORTED_NOTICE,
            storage_provider="",
            bucket="",
        )

    if platform_storage_configured():
        try:
            provider, config, credentials = get_platform_storage_config()
        except ValueError:
            return ImportDestination(
                kind=KIND_LOCAL,
                resolved=None,
                notice=LOCAL_NOTICE,
                storage_provider="",
                bucket="",
            )
        resolved = ResolvedStorage(
            provider=provider,
            config=config,
            credentials=credentials,
            storage_provider=Organization.STORAGE_BACKEND_PLATFORM,
            storage_record=None,
        )
        bucket = (config.get("bucket") or "").strip()
        return ImportDestination(
            kind=KIND_PLATFORM,
            resolved=resolved,
            notice=PLATFORM_NOTICE,
            storage_provider=SystemAcquisition.STORAGE_PROVIDER_PLATFORM,
            bucket=bucket,
        )

    return ImportDestination(
        kind=KIND_LOCAL,
        resolved=None,
        notice=LOCAL_NOTICE,
        storage_provider="",
        bucket="",
    )


def velociraptor_object_key(
    org: Organization,
    system: System,
    flow_id: str,
    normalized_path: str,
) -> str:
    """org / system / acquisitions / velociraptor / flow_id / normalized path."""
    return build_object_key(
        app_storage_prefix(),
        org.folder_path,
        system.folder_path,
        "acquisitions",
        "velociraptor",
        flow_id,
        normalized_path,
    )


def multipart_upload_local_file(
    resolved: ResolvedStorage,
    local_path: str,
    object_key: str,
    *,
    content_type: str = "application/octet-stream",
    multipart_threshold: int | None = None,
) -> None:
    """Upload via boto3 managed multipart (upload_file + TransferConfig).

    Must not use the single-PUT ``upload_local_file`` helper (S3 5 GB PUT cap).
    """
    from boto3.s3.transfer import TransferConfig
    from django.conf import settings

    client, bucket = _s3_client_for_resolved(resolved)
    threshold = int(
        multipart_threshold
        if multipart_threshold is not None
        else getattr(settings, "VELOCIRAPTOR_MULTIPART_THRESHOLD_BYTES", 8 * 1024 * 1024)
    )
    config = TransferConfig(
        multipart_threshold=max(1, threshold),
        multipart_chunksize=max(threshold, 8 * 1024 * 1024),
        use_threads=True,
    )
    client.upload_file(
        local_path,
        bucket,
        object_key,
        ExtraArgs={"ContentType": content_type},
        Config=config,
    )


def head_uploaded_size(resolved: ResolvedStorage, object_key: str) -> int:
    client, bucket = _s3_client_for_resolved(resolved)
    return head_object_size(client, bucket=bucket, object_key=object_key)


def s3_client_for_recorded_acquisition(acquisition: SystemAcquisition):
    """Rebuild an S3 client from the recorded storage location (AC 29).

    Ignores today's resolver: a later customer-bucket verification must not
    redirect downloads of files that were uploaded to the platform bucket.
    """
    bucket = (acquisition.storage_bucket or "").strip()
    if not acquisition.cloud_object_key or not bucket:
        raise StorageNotConfiguredError("No recorded cloud location for this file.")

    if acquisition.storage_provider == SystemAcquisition.STORAGE_PROVIDER_PLATFORM:
        provider, config, credentials = get_platform_storage_config()
        config = dict(config)
        config["bucket"] = bucket
        client = build_object_client(provider, config, credentials)
        return client, bucket

    if acquisition.storage_provider == SystemAcquisition.STORAGE_PROVIDER_CUSTOMER:
        from processor.storage_backends.resolver import get_storage_record_for_organization

        storage = get_storage_record_for_organization(acquisition.organization)
        if not storage:
            raise StorageNotConfiguredError("Customer storage credentials are not available.")
        record, credentials = storage
        config = sanitize_user_storage_config(dict(record.config or {}))
        config["bucket"] = bucket
        client = build_object_client(record.provider, config, credentials)
        return client, bucket

    raise StorageNotConfiguredError("This file has no recorded cloud storage provider.")


def download_recorded_object_to_path(acquisition: SystemAcquisition, dest_path: str) -> int:
    from processor.storage_backends.s3_client import download_object_to_path

    client, bucket = s3_client_for_recorded_acquisition(acquisition)
    download_object_to_path(
        client,
        bucket=bucket,
        object_key=acquisition.cloud_object_key,
        dest_path=dest_path,
    )
    return head_object_size(client, bucket=bucket, object_key=acquisition.cloud_object_key)


def recorded_object_size(acquisition: SystemAcquisition) -> int:
    client, bucket = s3_client_for_recorded_acquisition(acquisition)
    return head_object_size(client, bucket=bucket, object_key=acquisition.cloud_object_key)
