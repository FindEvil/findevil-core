"""Human-readable cloud object locations for acquisition archives."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

from ..models import Organization, OrganizationStorageBackend
from .resolver import get_storage_record_for_organization

_PROVIDER_LABELS = dict(OrganizationStorageBackend.PROVIDER_CHOICES)


def _provider_label(provider: str | None) -> str:
    if not provider:
        return "Cloud storage"
    return _PROVIDER_LABELS.get(provider, provider.replace("_", " ").title())


def _bucket_from_config(provider: str, config: dict[str, Any]) -> str:
    from .s3_client import get_bucket_name

    try:
        return get_bucket_name(provider, config)
    except ValueError:
        return (config.get("bucket") or config.get("container") or "").strip()


def _build_storage_uri(provider: str, config: dict[str, Any], object_key: str) -> str:
    bucket = _bucket_from_config(provider, config)
    if not bucket:
        return object_key
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        account = (config.get("account_name") or "").strip()
        if account:
            return f"azure://{account}/{bucket}/{object_key}"
    return f"s3://{bucket}/{object_key}"


def _build_console_url(provider: str, config: dict[str, Any], object_key: str) -> str | None:
    bucket = (config.get("bucket") or "").strip()
    region = (config.get("region") or "").strip()
    if not bucket or not object_key:
        return None

    if provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
        if not region:
            return None
        encoded_key = quote(object_key, safe="")
        return (
            f"https://{region}.console.aws.amazon.com/s3/object/{bucket}"
            f"?region={region}&prefix={encoded_key}"
        )

    if provider == OrganizationStorageBackend.PROVIDER_ORACLE_OSS:
        namespace = (config.get("namespace") or "").strip()
        if not namespace or not region:
            return None
        encoded_key = quote(object_key, safe="")
        return (
            "https://cloud.oracle.com/object-storage/buckets/"
            f"{namespace}/{bucket}/objects/{encoded_key}?region={region}"
        )

    if provider == OrganizationStorageBackend.PROVIDER_GCP_GCS:
        encoded_key = quote(object_key, safe="/")
        return f"https://console.cloud.google.com/storage/browser/_details/{bucket}/{encoded_key}"

    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        account = (config.get("account_name") or "").strip()
        if not account:
            return None
        encoded_key = quote(object_key, safe="/")
        return f"https://{account}.blob.core.windows.net/{bucket}/{encoded_key}"

    return None


_UNSET = object()


def describe_cloud_object_location(
    organization: Organization,
    object_key: str | None,
    *,
    storage: Any = _UNSET,
) -> dict[str, Any] | None:
    """Return display metadata for a stored object key (no credentials)."""
    key = (object_key or "").strip()
    if not key:
        return None

    base: dict[str, Any] = {
        "provider": None,
        "provider_label": _provider_label(None),
        "bucket": None,
        "region": None,
        "namespace": None,
        "object_key": key,
        "storage_uri": key,
        "console_url": None,
    }

    resolved_storage = (
        get_storage_record_for_organization(organization) if storage is _UNSET else storage
    )
    if not resolved_storage:
        return base

    record, _credentials = resolved_storage
    config = record.config or {}
    provider = record.provider
    bucket = _bucket_from_config(provider, config) or None
    region = (config.get("region") or "").strip() or None
    namespace = (config.get("namespace") or "").strip() or None

    return {
        "provider": provider,
        "provider_label": _provider_label(provider),
        "bucket": bucket,
        "region": region,
        "namespace": namespace,
        "object_key": key,
        "storage_uri": _build_storage_uri(provider, config, key),
        "console_url": _build_console_url(provider, config, key),
    }
