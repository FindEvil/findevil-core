"""Cache-first OSINT enrichment with egress guardrails and request coalescing."""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone as django_timezone

from processor.ioc_normalize import dedupe_key
from processor.models import Organization, OrganizationOsintIntegration, OsintEnrichmentCache
from processor.osint.egress import egress_allowed_ioc, osint_offline_mode
from processor.osint.integration_policy import (
    provider_works_offline,
    resolve_enrichment_credentials,
)
from processor.osint.integration_state import (
    greynoise_background_auto_enrich_blocked,
    merge_provider_settings,
)
from processor.osint.providers.base import ProviderCredentials
from processor.osint.registry import get_provider, list_provider_ids
from processor.osint.types import IocSpec, OsintNormalizedResult, OsintResponseStatus

logger = logging.getLogger(__name__)

_COALESCE_POLL_SECONDS = 0.15
_COALESCE_MAX_WAIT_SECONDS = 10.0


def _now() -> datetime:
    return django_timezone.now()


def _cache_row_valid(row: OsintEnrichmentCache) -> bool:
    if row.expires_at and row.expires_at > _now():
        return True
    return False


def _result_from_row(row: OsintEnrichmentCache) -> OsintNormalizedResult:
    return OsintNormalizedResult(
        provider=row.provider_id,
        ioc_type=row.ioc_type,
        value=row.normalized_value,
        tags=list(row.tags or []),
        summary=row.summary or "",
        fetched_at=row.fetched_at,
        expires_at=row.expires_at,
        raw_status=row.raw_status,
        extra=dict(row.payload or {}),
    )


def _save_cache(
    *,
    org: Organization,
    provider_id: str,
    ioc: IocSpec,
    result: OsintNormalizedResult | None,
    raw_status: str,
    ttl_seconds: int,
) -> OsintEnrichmentCache:
    now = _now()
    expires = now + timedelta(seconds=max(1, ttl_seconds))
    defaults = {
        "normalized_value": ioc.normalized_value,
        "tags": list(result.tags) if result else [],
        "summary": (result.summary if result else "") or "",
        "raw_status": raw_status,
        "fetched_at": now,
        "expires_at": expires,
        "in_flight_at": None,
        "payload": result.extra if result else {},
    }
    row, _created = OsintEnrichmentCache.objects.update_or_create(
        organization=org,
        provider_id=provider_id,
        ioc_type=ioc.ioc_type,
        normalized_value=ioc.normalized_value,
        defaults=defaults,
    )
    return row


def _org_rate_limited(org: Organization, provider_id: str) -> bool:
    pid = provider_id.lower()
    if pid == "virustotal":
        from processor.models import OrganizationVirusTotalIntegration

        row = OrganizationVirusTotalIntegration.objects.filter(organization=org).first()
        if row and row.rate_limited_until and row.rate_limited_until > _now():
            return True
        return False
    row = OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).first()
    if row and row.rate_limited_until and row.rate_limited_until > _now():
        return True
    return False


def _set_rate_limit(org: Organization, provider_id: str, seconds: int) -> None:
    until = _now() + timedelta(seconds=max(1, seconds))
    pid = provider_id.lower()
    if pid == "virustotal":
        from processor.models import OrganizationVirusTotalIntegration

        OrganizationVirusTotalIntegration.objects.filter(organization=org).update(
            rate_limited_until=until,
            last_error="OSINT provider rate limited",
        )
        return
    OrganizationOsintIntegration.objects.filter(organization=org, provider_id=pid).update(
        rate_limited_until=until,
        last_error="OSINT provider rate limited",
    )


def _run_provider_lookup(
    provider_id: str,
    credentials: ProviderCredentials,
    ioc: IocSpec,
    *,
    org: Organization | None = None,
) -> tuple[str, OsintNormalizedResult | None, int | None]:
    provider = get_provider(provider_id)
    if not provider:
        return "error", None, None
    outcome = provider.lookup(credentials, ioc)
    if org and outcome.integration_settings_patch:
        merge_provider_settings(org, provider_id, outcome.integration_settings_patch)
    if outcome.raw_status == "rate_limited":
        return "rate_limited", None, outcome.retry_after_seconds
    if outcome.raw_status == "not_found":
        return "not_found", None, None
    if outcome.raw_status != "ok" or not outcome.result:
        return "error", None, None
    return "ok", outcome.result, None


def _wait_for_coalesced_cache(
    org: Organization,
    provider_id: str,
    ioc: IocSpec,
) -> OsintEnrichmentCache | None:
    deadline = time.monotonic() + _COALESCE_MAX_WAIT_SECONDS
    while time.monotonic() < deadline:
        row = OsintEnrichmentCache.objects.filter(
            organization=org,
            provider_id=provider_id,
            ioc_type=ioc.ioc_type,
            normalized_value=ioc.normalized_value,
        ).first()
        if row and _cache_row_valid(row) and not row.in_flight_at:
            return row
        if row and row.in_flight_at is None and _cache_row_valid(row):
            return row
        time.sleep(_COALESCE_POLL_SECONDS)
    return None


def enrich_one(
    org: Organization,
    provider_id: str,
    ioc_type: str,
    value: str,
    *,
    providers: list[str] | None = None,
    background: bool = False,
) -> dict:
    """
    Enrich a single IOC for one provider (or check policy for provider list endpoint).

    Returns API payload with status and optional result.
    """
    pid = (provider_id or "").strip().lower()
    if providers and pid not in providers:
        return {
            "provider": pid,
            "ioc_type": ioc_type,
            "value": value,
            "status": "error",
            "detail": "provider not requested",
        }

    key = dedupe_key(ioc_type, value)
    if not key:
        return {
            "provider": pid,
            "ioc_type": ioc_type,
            "value": value,
            "status": "error",
            "detail": "invalid ioc shape",
        }
    ioc_t, normalized = key
    ioc = IocSpec(ioc_type=ioc_t, value=value.strip(), normalized_value=normalized)

    if osint_offline_mode() and not provider_works_offline(pid):
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": normalized,
            "status": "offline",
        }

    allowed, norm = egress_allowed_ioc(ioc_t, value)
    ioc = IocSpec(ioc_type=ioc_t, value=value.strip(), normalized_value=norm)
    if not allowed:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "blocked_private",
        }

    provider = get_provider(pid)
    if not provider:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "error",
            "detail": "unknown provider",
        }

    creds, integration, _decrypt_err = resolve_enrichment_credentials(org, pid)
    if not integration.configured:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "not_configured",
        }
    if creds is None and pid != "ipinfo":
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "not_configured",
        }
    if not integration.enabled:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "disabled",
        }

    if background:
        if not integration.auto_enrich:
            return {
                "provider": pid,
                "ioc_type": ioc_t,
                "value": norm,
                "status": "disabled",
                "detail": "auto_enrich disabled",
            }
        if pid == "greynoise":
            block_detail = greynoise_background_auto_enrich_blocked(org)
            if block_detail:
                return {
                    "provider": pid,
                    "ioc_type": ioc_t,
                    "value": norm,
                    "status": "disabled",
                    "detail": block_detail,
                }

    if _org_rate_limited(org, pid):
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "rate_limited",
        }

    cached = OsintEnrichmentCache.objects.filter(
        organization=org,
        provider_id=pid,
        ioc_type=ioc.ioc_type,
        normalized_value=ioc.normalized_value,
    ).first()
    if cached and _cache_row_valid(cached) and not cached.in_flight_at:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": _map_raw_to_response(cached.raw_status),
            "result": _result_from_row(cached).to_dict(),
            "cached": True,
        }

    fetch_leader = False
    with transaction.atomic():
        row = (
            OsintEnrichmentCache.objects.select_for_update()
            .filter(
                organization=org,
                provider_id=pid,
                ioc_type=ioc.ioc_type,
                normalized_value=ioc.normalized_value,
            )
            .first()
        )
        if row and _cache_row_valid(row) and not row.in_flight_at:
            return {
                "provider": pid,
                "ioc_type": ioc_t,
                "value": norm,
                "status": _map_raw_to_response(row.raw_status),
                "result": _result_from_row(row).to_dict(),
                "cached": True,
            }
        if row and row.in_flight_at and row.in_flight_at > _now() - timedelta(seconds=60):
            fetch_leader = False
        else:
            OsintEnrichmentCache.objects.update_or_create(
                organization=org,
                provider_id=pid,
                ioc_type=ioc.ioc_type,
                normalized_value=ioc.normalized_value,
                defaults={
                    "in_flight_at": _now(),
                    "raw_status": "ok",
                    "tags": [],
                    "summary": "",
                    "payload": {},
                },
            )
            fetch_leader = True

    if not fetch_leader:
        waited = _wait_for_coalesced_cache(org, pid, ioc)
        if waited and _cache_row_valid(waited):
            return {
                "provider": pid,
                "ioc_type": ioc_t,
                "value": norm,
                "status": _map_raw_to_response(waited.raw_status),
                "result": _result_from_row(waited).to_dict(),
                "cached": True,
            }
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "error",
            "detail": "timed out waiting for coalesced lookup",
        }

    lookup_creds = creds or ProviderCredentials(api_key="", api_base_url="")
    try:
        raw_status, result, retry_after = _run_provider_lookup(pid, lookup_creds, ioc, org=org)
    finally:
        OsintEnrichmentCache.objects.filter(
            organization=org,
            provider_id=pid,
            ioc_type=ioc.ioc_type,
            normalized_value=ioc.normalized_value,
        ).update(in_flight_at=None)

    if raw_status == "rate_limited":
        _set_rate_limit(org, pid, retry_after or 60)
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "rate_limited",
        }

    ttl = provider.ttl_for(ioc.ioc_type, raw_status=raw_status)
    if raw_status == "not_found":
        _save_cache(
            org=org,
            provider_id=pid,
            ioc=ioc,
            result=None,
            raw_status="not_found",
            ttl_seconds=ttl,
        )
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "not_found",
            "cached": False,
        }

    if raw_status != "ok" or not result:
        return {
            "provider": pid,
            "ioc_type": ioc_t,
            "value": norm,
            "status": "error",
        }

    now = _now()
    result.fetched_at = now
    result.expires_at = now + timedelta(seconds=ttl)
    row = _save_cache(
        org=org,
        provider_id=pid,
        ioc=ioc,
        result=result,
        raw_status="ok",
        ttl_seconds=ttl,
    )
    return {
        "provider": pid,
        "ioc_type": ioc_t,
        "value": norm,
        "status": "ok",
        "result": _result_from_row(row).to_dict(),
        "cached": False,
    }


def _map_raw_to_response(raw_status: str) -> OsintResponseStatus:
    if raw_status == "not_found":
        return "not_found"
    if raw_status == "rate_limited":
        return "rate_limited"
    if raw_status == "blocked_private":
        return "blocked_private"
    if raw_status == "offline":
        return "offline"
    if raw_status == "ok":
        return "ok"
    return "error"


def enrich_ioc(
    org: Organization,
    ioc_type: str,
    value: str,
    *,
    provider_ids: list[str] | None = None,
) -> dict:
    """Bulk enrichment across providers for one IOC."""
    pids = provider_ids or list_provider_ids()
    results = [enrich_one(org, pid, ioc_type, value) for pid in pids]
    return {"ioc_type": ioc_type, "value": value, "providers": results}


def enrich_bulk(
    org: Organization,
    items: list[dict],
    *,
    provider_ids: list[str] | None = None,
) -> dict:
    out = []
    for item in items:
        ioc_type = str(item.get("ioc_type") or "")
        val = str(item.get("value") or "")
        out.append(enrich_ioc(org, ioc_type, val, provider_ids=provider_ids))
    return {"results": out}
