"""Provider-specific enrichment gating (e.g. IPinfo local baseline without BYO key)."""

from __future__ import annotations

from processor.models import Organization, OrganizationOsintIntegration
from processor.osint.credentials import OsintIntegrationStatus, load_provider_credentials
from processor.osint.ipinfo.mmdb import mmdb_is_available
from processor.osint.providers.base import ProviderCredentials


def provider_works_offline(provider_id: str) -> bool:
    pid = (provider_id or "").strip().lower()
    if pid == "ipinfo" and mmdb_is_available():
        return True
    return False


def resolve_ipinfo_enrichment(
    org: Organization,
) -> tuple[ProviderCredentials | None, OsintIntegrationStatus, str | None]:
    """IPinfo is available with local MMDB even when no org integration row exists."""
    creds, status, err = load_provider_credentials(org, "ipinfo")
    if mmdb_is_available():
        row = OrganizationOsintIntegration.objects.filter(
            organization=org, provider_id="ipinfo"
        ).first()
        enabled = row.enabled if row else True
        auto_enrich = row.auto_enrich if row else False
        api_key = creds.api_key if creds else ""
        api_base = creds.api_base_url if creds else ""
        effective = ProviderCredentials(api_key=api_key or "", api_base_url=api_base or "")
        return (
            effective,
            OsintIntegrationStatus(
                configured=True,
                enabled=enabled,
                auto_enrich=auto_enrich,
                api_base_url=api_base,
                connected_at=row.connected_at if row else None,
                verified_at=row.verified_at if row else None,
                last_error=err or (row.last_error if row else ""),
                quota_remaining=row.quota_remaining if row else None,
                quota_reset_at=row.quota_reset_at if row else None,
                rate_limited_until=row.rate_limited_until if row else None,
            ),
            err,
        )
    return creds, status, err


def resolve_enrichment_credentials(
    org: Organization,
    provider_id: str,
) -> tuple[ProviderCredentials | None, OsintIntegrationStatus, str | None]:
    pid = (provider_id or "").strip().lower()
    if pid == "ipinfo":
        return resolve_ipinfo_enrichment(org)
    return load_provider_credentials(org, pid)
