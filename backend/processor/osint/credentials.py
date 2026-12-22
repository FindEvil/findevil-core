"""Load org-scoped OSINT provider credentials (encrypted at rest)."""

from __future__ import annotations

from dataclasses import dataclass

from processor.integration_crypto import decrypt_secret, try_decrypt_secret
from processor.models import (
    Organization,
    OrganizationOsintIntegration,
    OrganizationVirusTotalIntegration,
)
from processor.osint.providers.base import ProviderCredentials
from processor.virustotal_client import DEFAULT_VT_API_BASE


@dataclass
class OsintIntegrationStatus:
    configured: bool
    enabled: bool = False
    auto_enrich: bool = False
    api_base_url: str = ""
    connected_at: object | None = None
    verified_at: object | None = None
    last_error: str = ""
    quota_remaining: int | None = None
    quota_reset_at: object | None = None
    rate_limited_until: object | None = None


def mask_api_key(key: str) -> str:
    raw = (key or "").strip()
    if len(raw) <= 4:
        return "****"
    return f"…{raw[-4:]}"


def load_provider_credentials(
    org: Organization,
    provider_id: str,
) -> tuple[ProviderCredentials | None, OsintIntegrationStatus, str | None]:
    """Return (credentials, status, decrypt_error)."""
    pid = (provider_id or "").strip().lower()
    if pid == "virustotal":
        row = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        if not row:
            return None, OsintIntegrationStatus(configured=False), None
        plain, err = try_decrypt_secret(row.api_key_encrypted)
        if plain is None:
            return (
                None,
                OsintIntegrationStatus(
                    configured=True,
                    enabled=row.enabled,
                    auto_enrich=row.auto_enrich,
                    api_base_url=row.api_base_url,
                    connected_at=row.connected_at,
                    verified_at=row.verified_at,
                    last_error=err or row.last_error,
                ),
                err,
            )
        creds = ProviderCredentials(
            api_key=plain, api_base_url=row.api_base_url or DEFAULT_VT_API_BASE
        )
        return (
            creds,
            OsintIntegrationStatus(
                configured=True,
                enabled=row.enabled,
                auto_enrich=row.auto_enrich,
                api_base_url=row.api_base_url,
                connected_at=row.connected_at,
                verified_at=row.verified_at,
                last_error=row.last_error,
            ),
            None,
        )

    row = OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).first()
    if not row:
        return None, OsintIntegrationStatus(configured=False), None
    plain, err = try_decrypt_secret(row.api_key_encrypted)
    status = OsintIntegrationStatus(
        configured=True,
        enabled=row.enabled,
        auto_enrich=row.auto_enrich,
        api_base_url=row.api_base_url,
        connected_at=row.connected_at,
        verified_at=row.verified_at,
        last_error=err or row.last_error,
        quota_remaining=row.quota_remaining,
        quota_reset_at=row.quota_reset_at,
        rate_limited_until=row.rate_limited_until,
    )
    if plain is None:
        return None, status, err
    meta = row.provider_settings or {}
    meta_items = tuple(sorted((str(k), v) for k, v in meta.items()))
    return (
        ProviderCredentials(
            api_key=plain,
            api_base_url=row.api_base_url,
            metadata=meta_items,
        ),
        status,
        None,
    )


def integration_enabled(org: Organization, provider_id: str) -> bool:
    _creds, status, _err = load_provider_credentials(org, provider_id)
    return bool(status.configured and status.enabled)


def set_integration_secrets(
    *,
    org: Organization,
    provider_id: str,
    api_key_plain: str,
    api_base_url: str = "",
    enabled: bool | None = None,
    auto_enrich: bool | None = None,
    from_verify: bool = False,
) -> None:
    from django.utils import timezone

    from processor.integration_crypto import encrypt_secret

    pid = (provider_id or "").strip().lower()
    enc = encrypt_secret(api_key_plain)
    now = timezone.now()
    if pid == "virustotal":
        defaults = {
            "api_key_encrypted": enc,
            "api_base_url": api_base_url,
            "connected_at": now,
            "verified_at": now,
            "last_error": "",
        }
        if enabled is not None:
            defaults["enabled"] = enabled
        if auto_enrich is not None:
            defaults["auto_enrich"] = auto_enrich
        OrganizationVirusTotalIntegration.objects.update_or_create(
            organization=org,
            defaults=defaults,
        )
        return

    defaults = {
        "api_key_encrypted": enc,
        "api_base_url": api_base_url,
        "connected_at": now,
        "verified_at": now if from_verify else now,
        "last_error": "",
    }
    if enabled is not None:
        defaults["enabled"] = enabled
    if auto_enrich is not None:
        defaults["auto_enrich"] = auto_enrich
    OrganizationOsintIntegration.objects.update_or_create(
        organization=org,
        provider_id=pid,
        defaults=defaults,
    )


def decrypt_row_key(encrypted: str) -> str:
    return decrypt_secret(encrypted)
