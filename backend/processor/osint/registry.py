"""Registry of OSINT provider implementations."""

from __future__ import annotations

from django.conf import settings

from processor.osint.providers.base import OsintProvider
from processor.osint.providers.greynoise import GreyNoiseOsintProvider
from processor.osint.providers.ipinfo import IpinfoOsintProvider
from processor.osint.providers.mock import MockOsintProvider
from processor.osint.providers.virustotal import VirusTotalOsintProvider

_REGISTRY: dict[str, OsintProvider] = {}
_BOOTSTRAPPED = False


def _ensure_loaded() -> None:
    global _BOOTSTRAPPED
    if not _BOOTSTRAPPED:
        _REGISTRY["virustotal"] = VirusTotalOsintProvider()
        _REGISTRY["ipinfo"] = IpinfoOsintProvider()
        _REGISTRY["greynoise"] = GreyNoiseOsintProvider()
        _BOOTSTRAPPED = True
    if getattr(settings, "OSINT_REGISTER_MOCK_PROVIDER", False):
        _REGISTRY["mock"] = MockOsintProvider()
    else:
        _REGISTRY.pop("mock", None)


def get_provider(provider_id: str) -> OsintProvider | None:
    _ensure_loaded()
    return _REGISTRY.get((provider_id or "").strip().lower())


def list_provider_ids() -> list[str]:
    _ensure_loaded()
    return sorted(_REGISTRY.keys())


def provider_manifest(provider_id: str) -> dict | None:
    provider = get_provider(provider_id)
    if not provider:
        return None
    payload = {
        "provider_id": provider.provider_id,
        "supported_ioc_types": sorted(provider.supported_ioc_types),
        "ttl_seconds_by_type": dict(provider.ttl_seconds_by_type),
        "negative_ttl_seconds": provider.negative_ttl_seconds,
    }
    extra_fn = getattr(provider, "manifest_extra", None)
    if callable(extra_fn):
        extra = extra_fn()
        if extra:
            payload.update(extra)
    return payload


def all_manifests() -> list[dict]:
    return [m for pid in list_provider_ids() if (m := provider_manifest(pid))]
