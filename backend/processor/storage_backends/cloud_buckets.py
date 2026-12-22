"""Unified organization cloud bucket helpers (storage + intake)."""

from __future__ import annotations

import json
import logging
from typing import Any

from django.db import transaction

from ..integration_crypto import decrypt_secret
from ..models import (
    Organization,
    OrganizationCloudBucket,
    OrganizationIntakeBucket,
    OrganizationStorageBackend,
)
from .base import test_storage_connection
from .intake import INTAKE_READ_ONLY_NOTE, test_intake_connection
from .resolver import ResolvedStorage
from .s3_client import sanitize_user_storage_config

logger = logging.getLogger(__name__)


def decrypt_cloud_bucket_credentials(bucket: OrganizationCloudBucket) -> dict[str, str]:
    raw = decrypt_secret(bucket.credentials_encrypted)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid cloud bucket credentials payload.")
    return {str(k): str(v) for k, v in data.items()}


def test_cloud_bucket_roles(
    provider: str,
    config: dict[str, Any],
    credentials: dict[str, str],
    *,
    allow_storage: bool,
    allow_intake: bool,
) -> tuple[bool, str]:
    if not allow_storage and not allow_intake:
        return False, "Choose at least one use: storage and/or Acquire import."

    if allow_storage:
        ok, detail = test_storage_connection(provider, config, credentials)
        if not ok:
            return ok, detail
        if allow_intake:
            read_ok, read_detail = test_intake_connection(provider, config, credentials)
            if not read_ok:
                return (
                    False,
                    f"Storage test passed but read-only import test failed: {read_detail}",
                )
            return True, f"{detail} {INTAKE_READ_ONLY_NOTE}"
        return ok, detail

    return test_intake_connection(provider, config, credentials)


def active_storage_bucket_for_organization(
    org: Organization,
) -> OrganizationCloudBucket | None:
    return (
        OrganizationCloudBucket.objects.filter(
            organization=org,
            allow_storage=True,
            is_active_storage=True,
            verified_at__isnull=False,
        )
        .order_by("-updated_at", "-id")
        .first()
    )


def intake_cloud_buckets_for_organization(org: Organization):
    return OrganizationCloudBucket.objects.filter(
        organization=org,
        allow_intake=True,
        verified_at__isnull=False,
    ).order_by("-updated_at", "-id")


def resolved_storage_from_cloud_bucket(bucket: OrganizationCloudBucket) -> ResolvedStorage:
    credentials = decrypt_cloud_bucket_credentials(bucket)
    return ResolvedStorage(
        provider=bucket.provider,
        config=sanitize_user_storage_config(dict(bucket.config or {})),
        credentials=credentials,
        storage_provider=Organization.STORAGE_BACKEND_CUSTOMER,
        storage_record=None,
        cloud_bucket=bucket,
    )


@transaction.atomic
def set_active_storage_bucket(org: Organization, bucket: OrganizationCloudBucket) -> None:
    if not bucket.allow_storage:
        raise ValueError("This bucket is not enabled for evidence storage.")
    if bucket.organization_id != org.id:
        raise ValueError("Bucket does not belong to this organization.")
    OrganizationCloudBucket.objects.filter(
        organization=org,
        is_active_storage=True,
    ).exclude(pk=bucket.pk).update(is_active_storage=False)
    bucket.is_active_storage = True
    bucket.save(update_fields=["is_active_storage", "updated_at"])


def sync_legacy_storage_backend_from_cloud_bucket(bucket: OrganizationCloudBucket) -> None:
    """Mirror the organization's active storage bucket into the legacy OneToOne row."""
    active = active_storage_bucket_for_organization(bucket.organization)
    if active is None:
        OrganizationStorageBackend.objects.filter(organization_id=bucket.organization_id).delete()
        return
    OrganizationStorageBackend.objects.update_or_create(
        organization_id=bucket.organization_id,
        defaults={
            "provider": active.provider,
            "config": sanitize_user_storage_config(dict(active.config or {})),
            "credentials_encrypted": active.credentials_encrypted,
            "verified_at": active.verified_at,
            "last_test_at": active.last_test_at,
            "last_error": active.last_error or "",
        },
    )
    if active.verified_at is None:
        OrganizationStorageBackend.objects.filter(organization_id=bucket.organization_id).update(
            verified_at=None
        )


def ensure_cloud_bucket_from_legacy_storage(org: Organization) -> OrganizationCloudBucket | None:
    """One-time style backfill when only legacy storage exists (tests / edge cases)."""
    legacy = OrganizationStorageBackend.objects.filter(organization=org).first()
    if not legacy:
        return None
    existing = OrganizationCloudBucket.objects.filter(
        organization=org,
        allow_storage=True,
        is_active_storage=True,
    ).first()
    if existing:
        return existing
    return OrganizationCloudBucket.objects.create(
        organization=org,
        name="Evidence storage",
        provider=legacy.provider,
        config=dict(legacy.config or {}),
        credentials_encrypted=legacy.credentials_encrypted,
        allow_storage=True,
        allow_intake=False,
        is_active_storage=True,
        verified_at=legacy.verified_at,
        last_test_at=legacy.last_test_at,
        last_error=legacy.last_error or "",
    )


def ensure_cloud_buckets_from_legacy_intake(org: Organization) -> None:
    for legacy in OrganizationIntakeBucket.objects.filter(organization=org):
        if OrganizationCloudBucket.objects.filter(
            organization=org,
            provider=legacy.provider,
            config=legacy.config,
            allow_intake=True,
            name=legacy.name or "",
        ).exists():
            continue
        OrganizationCloudBucket.objects.create(
            organization=org,
            name=legacy.name or "",
            provider=legacy.provider,
            config=dict(legacy.config or {}),
            credentials_encrypted=legacy.credentials_encrypted,
            allow_storage=False,
            allow_intake=True,
            is_active_storage=False,
            verified_at=legacy.verified_at,
            last_test_at=legacy.last_test_at,
            last_error=legacy.last_error or "",
        )
