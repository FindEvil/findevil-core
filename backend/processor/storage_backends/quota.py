"""Organization storage quota enforcement and usage tracking."""

from __future__ import annotations

from django.conf import settings
from django.core.cache import cache
from django.db.models import F, Value
from django.db.models.functions import Greatest

from ..models import Organization

_PRESIGN_RESERVATION_PREFIX = "storage_presign_reservation:"


class QuotaExceededError(Exception):
    def __init__(self, *, used: int, limit: int, additional: int = 0):
        self.used = used
        self.limit = limit
        self.additional = additional
        super().__init__(
            f"Storage quota exceeded: used={used}, limit={limit}, requested={additional}"
        )


def _presign_reservation_cache_key(org_id: int, object_key: str) -> str:
    return f"{_PRESIGN_RESERVATION_PREFIX}{org_id}:{object_key}"


def assert_quota(org: Organization, additional_bytes: int) -> None:
    if additional_bytes < 0:
        raise ValueError("additional_bytes must be non-negative")
    org.refresh_from_db(fields=["storage_used_bytes", "storage_limit_bytes"])
    if org.storage_used_bytes + additional_bytes > org.storage_limit_bytes:
        raise QuotaExceededError(
            used=org.storage_used_bytes,
            limit=org.storage_limit_bytes,
            additional=additional_bytes,
        )


def reserve_presign_quota(org: Organization, object_key: str, size_bytes: int) -> None:
    """Reserve org quota when issuing a presigned upload URL."""
    assert_quota(org, size_bytes)
    increment_storage_used(org, size_bytes)
    ttl = int(getattr(settings, "PRESIGNED_UPLOAD_EXPIRY_SECONDS", 3600)) + 300
    cache.set(_presign_reservation_cache_key(org.id, object_key), int(size_bytes), timeout=ttl)


def release_presign_quota(org: Organization, object_key: str) -> int:
    """Release a presign reservation; returns reserved bytes (0 if none)."""
    cache_key = _presign_reservation_cache_key(org.id, object_key)
    reserved = int(cache.get(cache_key) or 0)
    if reserved > 0:
        cache.delete(cache_key)
        decrement_storage_used(org, reserved)
    return reserved


def finalize_presign_quota(org: Organization, object_key: str, actual_size_bytes: int) -> None:
    """
    Convert a presign reservation into committed usage for a completed upload.

    If no reservation exists (legacy clients), increments usage by actual_size_bytes.
    """
    cache_key = _presign_reservation_cache_key(org.id, object_key)
    reserved = int(cache.get(cache_key) or 0)
    if reserved > 0:
        cache.delete(cache_key)
    if reserved <= 0:
        assert_quota(org, actual_size_bytes)
        increment_storage_used(org, actual_size_bytes)
        return
    delta = int(actual_size_bytes) - reserved
    if delta > 0:
        assert_quota(org, delta)
        increment_storage_used(org, delta)
    elif delta < 0:
        decrement_storage_used(org, -delta)


def increment_storage_used(org: Organization, delta_bytes: int) -> None:
    if delta_bytes <= 0:
        return
    Organization.objects.filter(pk=org.pk).update(
        storage_used_bytes=F("storage_used_bytes") + delta_bytes
    )


def decrement_storage_used(org: Organization, delta_bytes: int) -> None:
    if delta_bytes <= 0:
        return
    Organization.objects.filter(pk=org.pk).update(
        storage_used_bytes=Greatest(Value(0), F("storage_used_bytes") - delta_bytes)
    )


def set_storage_used_bytes(org: Organization, used_bytes: int) -> None:
    Organization.objects.filter(pk=org.pk).update(storage_used_bytes=max(0, used_bytes))
