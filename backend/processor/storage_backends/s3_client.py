"""Shared boto3 S3 client helpers for AWS S3 and OCI Object Storage."""

from __future__ import annotations

from typing import Any

from ..models import OrganizationStorageBackend
from .aws_regions import is_valid_aws_s3_region
from .oracle_oss import build_oci_s3_endpoint, is_valid_oci_namespace
from .oracle_regions import is_valid_oci_region

# Top-level namespace inside customer buckets (not user-configurable).
APP_OBJECT_STORAGE_PREFIX = "find-evil"

# Customer BYOB configs must not override S3 endpoints (SSRF risk via boto3).
_USER_FORBIDDEN_CONFIG_KEYS = frozenset({"endpoint_url"})


def sanitize_user_storage_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Remove server-controlled keys from organization storage config."""
    cleaned = dict(config or {})
    for key in _USER_FORBIDDEN_CONFIG_KEYS:
        cleaned.pop(key, None)
    return cleaned


def normalize_prefix(prefix: str) -> str:
    """Return a normalized object key prefix ending with '/' or empty string."""
    cleaned = (prefix or "").strip()
    if not cleaned:
        return ""
    return cleaned.rstrip("/") + "/"


def app_storage_prefix() -> str:
    """Return the fixed application prefix for all cloud object keys."""
    return normalize_prefix(APP_OBJECT_STORAGE_PREFIX)


def build_object_key(prefix: str, *parts: str) -> str:
    """Join prefix and path parts into a single object key."""
    segments: list[str] = []
    normalized = normalize_prefix(prefix)
    if normalized:
        segments.append(normalized.rstrip("/"))
    for part in parts:
        cleaned = (part or "").strip().strip("/")
        if cleaned:
            segments.append(cleaned)
    return "/".join(segments)


def build_s3_client(provider: str, config: dict[str, Any], credentials: dict[str, str]):
    """Build a boto3 S3 client for the given storage provider."""
    import boto3

    endpoint_url = (config.get("endpoint_url") or "").strip() or None

    if provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
        region = (config.get("region") or "").strip()
        access_key = (credentials.get("access_key_id") or "").strip()
        secret_key = (credentials.get("secret_access_key") or "").strip()
        if not region or not access_key or not secret_key:
            raise ValueError("region, access_key_id, and secret_access_key are required.")
        if endpoint_url is None and not is_valid_aws_s3_region(region):
            raise ValueError(f"Invalid AWS region: {region}.")
        client_kwargs: dict[str, Any] = {
            "service_name": "s3",
            "region_name": region,
            "aws_access_key_id": access_key,
            "aws_secret_access_key": secret_key,
        }
        if endpoint_url:
            client_kwargs["endpoint_url"] = endpoint_url
        return boto3.client(**client_kwargs)

    if provider == OrganizationStorageBackend.PROVIDER_ORACLE_OSS:
        namespace = (config.get("namespace") or "").strip()
        region = (config.get("region") or "").strip()
        access_key = (credentials.get("access_key") or "").strip()
        secret_key = (credentials.get("secret_key") or "").strip()
        if not access_key or not secret_key:
            raise ValueError("access_key and secret_key are required.")
        resolved_endpoint = endpoint_url
        if not resolved_endpoint:
            if not namespace or not region:
                raise ValueError("namespace and region are required for oracle_oss.")
            if not is_valid_oci_namespace(namespace):
                raise ValueError(f"Invalid OCI namespace: {namespace!r}")
            if not is_valid_oci_region(region):
                raise ValueError(f"Invalid OCI region: {region}.")
            resolved_endpoint = build_oci_s3_endpoint(namespace, region)
        return boto3.client(
            "s3",
            endpoint_url=resolved_endpoint,
            region_name=region or "us-east-1",
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
        )

    if provider == OrganizationStorageBackend.PROVIDER_GCP_GCS:
        # S3 interoperability HMAC keys; endpoint is always server-controlled.
        region = (config.get("region") or "auto").strip() or "auto"
        access_key = (credentials.get("access_key_id") or "").strip()
        secret_key = (credentials.get("secret_access_key") or "").strip()
        if not access_key or not secret_key:
            raise ValueError("access_key_id and secret_access_key are required for gcp_gcs.")
        resolved_endpoint = endpoint_url or "https://storage.googleapis.com"
        region_name = "us-east-1" if region in ("", "auto") else region
        return boto3.client(
            "s3",
            endpoint_url=resolved_endpoint,
            region_name=region_name,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
        )

    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        raise ValueError(
            "azure_blob does not use the S3 API; use azure-storage-blob via build_object_client()."
        )

    raise ValueError(f"Unsupported storage provider for S3 upload: {provider}")


def build_object_client(provider: str, config: dict[str, Any], credentials: dict[str, str]):
    """Return a storage client for uploads, intake, or deletes (S3 or Azure adapter)."""
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        from .azure_blob_client import build_azure_blob_object_client

        return build_azure_blob_object_client(config, credentials)
    return build_s3_client(provider, config, credentials)


def presign_put_url(
    client,
    *,
    bucket: str,
    object_key: str,
    content_type: str,
    expires_in: int,
    max_content_length: int | None = None,
) -> str:
    params: dict[str, object] = {
        "Bucket": bucket,
        "Key": object_key,
        "ContentType": content_type,
    }
    if max_content_length is not None and max_content_length > 0:
        params["ContentLength"] = int(max_content_length)
    return client.generate_presigned_url(
        "put_object",
        Params=params,
        ExpiresIn=expires_in,
        HttpMethod="PUT",
    )


def download_object_to_path(
    client,
    *,
    bucket: str,
    object_key: str,
    dest_path: str,
    on_progress=None,
) -> None:
    kwargs: dict[str, Any] = {}
    if on_progress is not None:
        total = head_object_size(client, bucket=bucket, object_key=object_key)
        downloaded = 0

        def _callback(nbytes: int) -> None:
            nonlocal downloaded
            downloaded += int(nbytes or 0)
            on_progress(downloaded, total)

        kwargs["Callback"] = _callback
    client.download_file(bucket, object_key, dest_path, **kwargs)


def download_object_to_fileobj(
    client,
    *,
    bucket: str,
    object_key: str,
    fileobj,
    on_progress=None,
) -> None:
    """Stream an object into a writable file-like object (for hashing writes)."""
    kwargs: dict[str, Any] = {}
    if on_progress is not None:
        total = head_object_size(client, bucket=bucket, object_key=object_key)
        downloaded = 0

        def _callback(nbytes: int) -> None:
            nonlocal downloaded
            downloaded += int(nbytes or 0)
            on_progress(downloaded, total)

        kwargs["Callback"] = _callback
    client.download_fileobj(bucket, object_key, fileobj, **kwargs)


def head_object_size(client, *, bucket: str, object_key: str) -> int:
    response = client.head_object(Bucket=bucket, Key=object_key)
    return int(response.get("ContentLength") or 0)


def sum_prefix_bytes(client, *, bucket: str, prefix: str) -> int:
    total = 0
    continuation: str | None = None
    normalized = normalize_prefix(prefix).rstrip("/")
    list_prefix = f"{normalized}/" if normalized else ""
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "Prefix": list_prefix}
        if continuation:
            kwargs["ContinuationToken"] = continuation
        response = client.list_objects_v2(**kwargs)
        for item in response.get("Contents") or []:
            total += int(item.get("Size") or 0)
        if not response.get("IsTruncated"):
            break
        continuation = response.get("NextContinuationToken")
    return total


def sum_prefix_bytes_for_provider(
    provider: str,
    config: dict[str, Any],
    credentials: dict[str, str],
    *,
    bucket: str,
    prefix: str,
) -> int:
    client = build_object_client(provider, config, credentials)
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        from .azure_blob_client import azure_sum_prefix_bytes

        return azure_sum_prefix_bytes(client, prefix)
    return sum_prefix_bytes(client, bucket=bucket, prefix=prefix)


def delete_objects_under_prefix_for_provider(
    provider: str,
    config: dict[str, Any],
    credentials: dict[str, str],
    *,
    bucket: str,
    prefix: str,
) -> int:
    client = build_object_client(provider, config, credentials)
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        from .azure_blob_client import azure_delete_objects_under_prefix

        return azure_delete_objects_under_prefix(client, prefix)
    return delete_objects_under_prefix(client, bucket=bucket, prefix=prefix)


def delete_objects_under_prefix(client, *, bucket: str, prefix: str) -> int:
    deleted = 0
    continuation: str | None = None
    normalized = normalize_prefix(prefix).rstrip("/")
    list_prefix = f"{normalized}/" if normalized else ""
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "Prefix": list_prefix}
        if continuation:
            kwargs["ContinuationToken"] = continuation
        response = client.list_objects_v2(**kwargs)
        keys = [{"Key": item["Key"]} for item in response.get("Contents") or []]
        if keys:
            client.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
            deleted += len(keys)
        if not response.get("IsTruncated"):
            break
        continuation = response.get("NextContinuationToken")
    return deleted


def get_bucket_name(provider: str, config: dict[str, Any]) -> str:
    if provider == OrganizationStorageBackend.PROVIDER_AZURE_BLOB:
        container = (config.get("container") or "").strip()
        if not container:
            raise ValueError("container is required in storage config.")
        return container
    bucket = (config.get("bucket") or "").strip()
    if not bucket:
        raise ValueError("bucket is required in storage config.")
    return bucket
