"""Platform-operated object storage configuration from environment."""

from __future__ import annotations

from django.conf import settings

from ..models import OrganizationStorageBackend


def platform_storage_configured() -> bool:
    return bool(
        (settings.PLATFORM_STORAGE_PROVIDER or "").strip()
        and (settings.PLATFORM_STORAGE_BUCKET or "").strip()
    )


def get_platform_storage_config() -> tuple[str, dict, dict[str, str]]:
    """
    Return (provider, config, credentials) for the platform bucket.

    Raises ValueError when required env vars are missing.

    When access-key env vars are empty, credentials are omitted so boto3 uses
    the instance role / default credential chain (aws-prod).
    """
    provider = (settings.PLATFORM_STORAGE_PROVIDER or "").strip()
    bucket = (settings.PLATFORM_STORAGE_BUCKET or "").strip()
    access_key = (settings.PLATFORM_STORAGE_ACCESS_KEY_ID or "").strip()
    secret_key = (settings.PLATFORM_STORAGE_SECRET_ACCESS_KEY or "").strip()
    region = (settings.PLATFORM_STORAGE_REGION or "").strip()
    endpoint_url = (settings.PLATFORM_STORAGE_ENDPOINT_URL or "").strip()

    if provider not in (
        OrganizationStorageBackend.PROVIDER_AWS_S3,
        OrganizationStorageBackend.PROVIDER_ORACLE_OSS,
    ):
        raise ValueError(f"Unsupported platform storage provider: {provider!r}")

    if not bucket:
        raise ValueError("PLATFORM_STORAGE_BUCKET is required.")

    if provider == OrganizationStorageBackend.PROVIDER_AWS_S3 and not region:
        raise ValueError("PLATFORM_STORAGE_REGION is required for aws_s3.")

    config: dict = {"bucket": bucket}
    if provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
        config["region"] = region
    elif provider == OrganizationStorageBackend.PROVIDER_ORACLE_OSS:
        namespace = (getattr(settings, "PLATFORM_STORAGE_NAMESPACE", "") or "").strip()
        if not namespace and not endpoint_url:
            raise ValueError(
                "PLATFORM_STORAGE_ENDPOINT_URL or namespace config required for oracle_oss."
            )
        if namespace:
            config["namespace"] = namespace
        if region:
            config["region"] = region

    if endpoint_url:
        config["endpoint_url"] = endpoint_url

    credentials: dict[str, str] = {}
    if access_key and secret_key:
        if provider == OrganizationStorageBackend.PROVIDER_AWS_S3:
            credentials = {
                "access_key_id": access_key,
                "secret_access_key": secret_key,
            }
        else:
            credentials = {
                "access_key": access_key,
                "secret_key": secret_key,
            }

    return provider, config, credentials
