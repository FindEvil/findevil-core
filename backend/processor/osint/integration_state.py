"""Persist non-secret OSINT integration state (provider tier, quota guards)."""

from __future__ import annotations

from typing import Any

from processor.models import Organization, OrganizationOsintIntegration
from processor.osint.greynoise_client import TIER_COMMUNITY, TIER_ENTERPRISE


def merge_provider_settings(
    org: Organization,
    provider_id: str,
    patch: dict[str, Any] | None,
) -> None:
    if not patch:
        return
    pid = (provider_id or "").strip().lower()
    row = OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).first()
    if not row:
        return
    current = dict(row.provider_settings or {})
    for key, value in patch.items():
        if value is None:
            current.pop(key, None)
        else:
            current[key] = value
    OrganizationOsintIntegration.objects.filter(pk=row.pk).update(provider_settings=current)


def greynoise_background_auto_enrich_blocked(org: Organization) -> str | None:
    """Return a detail string when background auto-enrich must not run (Community quota guard)."""
    row = OrganizationOsintIntegration.objects.filter(
        organization=org, provider_id="greynoise"
    ).first()
    if not row or not row.auto_enrich or not row.enabled:
        return "auto_enrich disabled"
    settings = dict(row.provider_settings or {})
    tier = str(settings.get("tier") or "").strip().lower()
    if tier == TIER_ENTERPRISE:
        return None
    if tier == TIER_COMMUNITY and settings.get("community_auto_enrich_override"):
        return None
    return (
        "Community-tier GreyNoise keys are limited to about 50 lookups per week; "
        "background auto-enrich is blocked. Use on-demand enrichment or upgrade the key."
    )
