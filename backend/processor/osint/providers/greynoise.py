"""GreyNoise OSINT provider (Community + Enterprise IP context; badge-only — never suppression)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from processor.osint.greynoise_client import (
    DEFAULT_GREYNOISE_API_BASE,
    GREYNOISE_ALLOWED_HOST_SUFFIXES,
    TIER_COMMUNITY,
    TIER_ENTERPRISE,
    TIER_UNKNOWN,
    GreyNoiseClientError,
    assert_allowed_greynoise_api_base_url,
    community_ip_lookup,
    detect_api_tier,
    enterprise_ip_bulk_lookup,
    enterprise_ip_lookup,
    verify_api_key,
)
from processor.osint.providers.base import OsintProvider, ProviderCredentials
from processor.osint.types import IocSpec, OsintNormalizedResult, ProviderLookupOutcome

_CACHE_TTL_IP = 172800  # 48h — aggressive cache for tight Community weekly quota
_NEGATIVE_TTL = 172800


def _metadata_dict(credentials: ProviderCredentials) -> dict[str, Any]:
    if not credentials.metadata:
        return {}
    return dict(credentials.metadata)


def _tier_from_metadata(credentials: ProviderCredentials) -> str:
    tier = str(_metadata_dict(credentials).get("tier") or "").strip().lower()
    if tier in (TIER_COMMUNITY, TIER_ENTERPRISE):
        return tier
    return TIER_UNKNOWN


def _build_tags(payload: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    if payload.get("riot") is True:
        tags.append("gn_riot")
    if payload.get("noise") is True:
        tags.append("gn_noise")
    classification = str(payload.get("classification") or "").strip()
    if classification:
        tags.append("gn_classification")
        tags.append(f"gn_classification:{classification}")
    name = str(payload.get("name") or "").strip()
    if name:
        tags.append("gn_name")
        tags.append(f"gn_name:{name[:120]}")
    last_seen = str(payload.get("last_seen") or "").strip()
    if last_seen:
        tags.append("gn_last_seen")
        tags.append(f"gn_last_seen:{last_seen}")
    return tags


def _summary_from_payload(payload: dict[str, Any]) -> str:
    parts: list[str] = []
    if payload.get("riot") is True:
        parts.append("RIOT")
    if payload.get("noise") is True:
        parts.append("noise")
    classification = str(payload.get("classification") or "").strip()
    if classification:
        parts.append(classification)
    name = str(payload.get("name") or "").strip()
    if name:
        parts.append(name)
    if parts:
        return "GreyNoise: " + ", ".join(parts)
    message = str(payload.get("message") or "").strip()
    if message:
        return f"GreyNoise: {message}"
    return "GreyNoise context available"


def _normalize_community_payload(data: dict[str, Any], ip: str) -> dict[str, Any]:
    return {
        "ip": data.get("ip") or ip,
        "noise": bool(data.get("noise")),
        "riot": bool(data.get("riot")),
        "classification": data.get("classification"),
        "name": data.get("name"),
        "link": data.get("link"),
        "last_seen": data.get("last_seen"),
        "message": data.get("message"),
    }


def _normalize_enterprise_payload(data: dict[str, Any], ip: str) -> dict[str, Any]:
    classification = data.get("classification")
    if isinstance(classification, dict):
        classification = classification.get("name") or classification.get("type")
    tags = data.get("tags") or data.get("tag") or []
    name = data.get("name") or data.get("actor") or ""
    if not name and isinstance(tags, list) and tags:
        name = str(tags[0])
    link = data.get("link") or data.get("visualization") or ""
    if not link and ip:
        link = f"https://viz.greynoise.io/map/{ip}"
    last_seen = data.get("last_seen") or data.get("last_seen_timestamp") or ""
    noise = data.get("noise")
    if noise is None:
        noise = data.get("seen") or data.get("scanning")
    riot = data.get("riot")
    if riot is None:
        riot = data.get("trust") == "benign" or data.get("riot") is True
    return {
        "ip": data.get("ip") or ip,
        "noise": bool(noise),
        "riot": bool(riot),
        "classification": classification,
        "name": name,
        "link": link,
        "last_seen": last_seen,
        "message": data.get("message") or "",
        "raw_enterprise": True,
    }


def _outcome_from_payload(
    provider_id: str,
    ioc: IocSpec,
    normalized: dict[str, Any],
    *,
    tier: str,
) -> ProviderLookupOutcome:
    now = datetime.now(timezone.utc)
    tags = _build_tags(normalized)
    link = str(normalized.get("link") or "").strip()
    extra: dict[str, Any] = {
        "link": link,
        "noise": normalized.get("noise"),
        "riot": normalized.get("riot"),
        "classification": normalized.get("classification"),
        "name": normalized.get("name"),
        "last_seen": normalized.get("last_seen"),
        "greynoise_tier": tier,
    }
    # RIOT/noise are context badges only — never used to auto-drop or suppress Leads.
    result = OsintNormalizedResult(
        provider=provider_id,
        ioc_type=ioc.ioc_type,
        value=ioc.normalized_value,
        tags=tags,
        summary=_summary_from_payload(normalized),
        fetched_at=now,
        raw_status="ok",
        extra=extra,
    )
    return ProviderLookupOutcome(
        raw_status="ok",
        result=result,
        integration_settings_patch={"tier": tier},
    )


class GreyNoiseOsintProvider(OsintProvider):
    provider_id = "greynoise"
    supported_ioc_types = frozenset({"ip"})
    ttl_seconds_by_type = {"ip": _CACHE_TTL_IP}
    negative_ttl_seconds = _NEGATIVE_TTL
    allowed_api_host_suffixes = GREYNOISE_ALLOWED_HOST_SUFFIXES

    def verify_credentials(self, credentials: ProviderCredentials) -> tuple[bool, str]:
        base = assert_allowed_greynoise_api_base_url(
            credentials.api_base_url or DEFAULT_GREYNOISE_API_BASE
        )
        return verify_api_key(credentials.api_key, base)

    def lookup(self, credentials: ProviderCredentials, ioc: IocSpec) -> ProviderLookupOutcome:
        if ioc.ioc_type != "ip":
            return ProviderLookupOutcome(raw_status="error", error_detail="unsupported ioc_type")

        api_base = credentials.api_base_url or DEFAULT_GREYNOISE_API_BASE
        tier = _tier_from_metadata(credentials)
        ip = ioc.normalized_value

        try:
            if tier == TIER_COMMUNITY:
                data = community_ip_lookup(credentials.api_key, ip, api_base_url=api_base)
                if data is None:
                    return ProviderLookupOutcome(
                        raw_status="not_found",
                        integration_settings_patch={"tier": TIER_COMMUNITY},
                    )
                normalized = _normalize_community_payload(data, ip)
                return _outcome_from_payload(self.provider_id, ioc, normalized, tier=TIER_COMMUNITY)

            if tier == TIER_ENTERPRISE:
                data = enterprise_ip_lookup(credentials.api_key, ip, api_base_url=api_base)
                if data is None:
                    return ProviderLookupOutcome(
                        raw_status="not_found",
                        integration_settings_patch={"tier": TIER_ENTERPRISE},
                    )
                normalized = _normalize_enterprise_payload(data, ip)
                return _outcome_from_payload(
                    self.provider_id, ioc, normalized, tier=TIER_ENTERPRISE
                )

            # Unknown tier: probe enterprise, fall back to Community.
            try:
                data = enterprise_ip_lookup(credentials.api_key, ip, api_base_url=api_base)
            except GreyNoiseClientError as exc:
                if exc.code == "greynoise_enterprise_forbidden":
                    tier = TIER_COMMUNITY
                    data = community_ip_lookup(credentials.api_key, ip, api_base_url=api_base)
                    if data is None:
                        return ProviderLookupOutcome(
                            raw_status="not_found",
                            integration_settings_patch={"tier": tier},
                        )
                    normalized = _normalize_community_payload(data, ip)
                    return _outcome_from_payload(self.provider_id, ioc, normalized, tier=tier)
                return self._client_error_outcome(exc)

            if data is None:
                return ProviderLookupOutcome(
                    raw_status="not_found",
                    integration_settings_patch={"tier": TIER_ENTERPRISE},
                )
            normalized = _normalize_enterprise_payload(data, ip)
            return _outcome_from_payload(self.provider_id, ioc, normalized, tier=TIER_ENTERPRISE)
        except GreyNoiseClientError as exc:
            return self._client_error_outcome(exc)
        except Exception:
            return ProviderLookupOutcome(raw_status="error", error_detail="GreyNoise lookup failed")

    def lookup_batch(
        self,
        credentials: ProviderCredentials,
        iocs: list[IocSpec],
    ) -> list[ProviderLookupOutcome]:
        if not iocs:
            return []
        tier = _tier_from_metadata(credentials)
        api_base = credentials.api_base_url or DEFAULT_GREYNOISE_API_BASE
        if tier not in (TIER_ENTERPRISE,):
            if tier == TIER_UNKNOWN:
                try:
                    detected = detect_api_tier(credentials.api_key, api_base)
                except GreyNoiseClientError as exc:
                    return [self._client_error_outcome(exc) for _ in iocs]
                tier = detected
            if tier != TIER_ENTERPRISE:
                return [self.lookup(credentials, ioc) for ioc in iocs]

        ips = [ioc.normalized_value for ioc in iocs]
        try:
            bulk_rows = enterprise_ip_bulk_lookup(credentials.api_key, ips, api_base_url=api_base)
        except GreyNoiseClientError as exc:
            if exc.code == "greynoise_enterprise_forbidden":
                return [self.lookup(credentials, ioc) for ioc in iocs]
            return [self._client_error_outcome(exc) for _ in iocs]

        by_ip = {
            str(row.get("ip") or row.get("ip_address") or "").strip(): row
            for row in bulk_rows
            if isinstance(row, dict)
        }
        patch = {"tier": TIER_ENTERPRISE}
        outcomes: list[ProviderLookupOutcome] = []
        for ioc in iocs:
            row = by_ip.get(ioc.normalized_value)
            if not row:
                outcomes.append(
                    ProviderLookupOutcome(
                        raw_status="not_found",
                        integration_settings_patch=patch,
                    )
                )
                continue
            normalized = _normalize_enterprise_payload(row, ioc.normalized_value)
            outcomes.append(
                _outcome_from_payload(self.provider_id, ioc, normalized, tier=TIER_ENTERPRISE)
            )
        return outcomes

    def _client_error_outcome(self, exc: GreyNoiseClientError) -> ProviderLookupOutcome:
        if exc.code == "greynoise_rate_limited":
            return ProviderLookupOutcome(raw_status="rate_limited", retry_after_seconds=120)
        if exc.code == "greynoise_unauthorized":
            return ProviderLookupOutcome(raw_status="error", error_detail=exc.message)
        return ProviderLookupOutcome(raw_status="error", error_detail=exc.message or exc.code)
