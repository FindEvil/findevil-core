"""IPinfo OSINT provider: local Lite MMDB baseline + optional REST API layering."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from processor.osint.egress import osint_offline_mode
from processor.osint.ipinfo.client import (
    BATCH_MAX,
    REST_CACHE_TTL_SECONDS,
    IpinfoClientError,
    detect_rest_tier,
    lookup_batch,
    lookup_ip_auto_route,
    tags_from_payload,
    verify_token,
)
from processor.osint.ipinfo.mmdb import (
    IPINFO_ATTRIBUTION,
    IPINFO_ATTRIBUTION_URL,
    IPINFO_LICENSE,
    lookup_lite_mmdb,
    mmdb_is_available,
    mmdb_metadata_payload,
)
from processor.osint.providers.base import OsintProvider, ProviderCredentials
from processor.osint.types import IocSpec, OsintNormalizedResult, ProviderLookupOutcome


def _merge_records(local: dict[str, Any] | None, remote: dict[str, Any] | None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if local:
        out.update(local)
    if remote:
        out.update({k: v for k, v in remote.items() if v is not None})
    return out


def _result_from_merged(
    provider_id: str,
    ioc: IocSpec,
    merged: dict[str, Any],
    *,
    source_layers: list[str],
    rest_tier: str | None = None,
) -> OsintNormalizedResult:
    now = datetime.now(timezone.utc)
    tags = tags_from_payload(merged)
    cc = merged.get("country_code") or merged.get("country") or ""
    asn = merged.get("asn") or ""
    summary_parts = [p for p in (cc, asn) if p]
    summary = (
        ", ".join(summary_parts) if summary_parts else f"IPinfo data for {ioc.normalized_value}"
    )
    extra = {
        "country": merged.get("country"),
        "country_code": merged.get("country_code"),
        "continent": merged.get("continent"),
        "continent_code": merged.get("continent_code"),
        "asn": merged.get("asn"),
        "as_name": merged.get("as_name"),
        "as_domain": merged.get("as_domain"),
        "attribution": IPINFO_ATTRIBUTION,
        "attribution_url": IPINFO_ATTRIBUTION_URL,
        "license": IPINFO_LICENSE,
        "source_layers": source_layers,
        "mmdb": mmdb_metadata_payload(),
    }
    if rest_tier:
        extra["rest_tier"] = rest_tier
    privacy = {k: v for k, v in merged.items() if str(k).startswith("is_")}
    if privacy:
        extra["privacy"] = privacy
    return OsintNormalizedResult(
        provider=provider_id,
        ioc_type=ioc.ioc_type,
        value=ioc.normalized_value,
        tags=tags,
        summary=summary,
        fetched_at=now,
        raw_status="ok",
        extra=extra,
    )


class IpinfoOsintProvider(OsintProvider):
    provider_id = "ipinfo"
    supported_ioc_types = frozenset({"ip"})
    ttl_seconds_by_type = {"ip": REST_CACHE_TTL_SECONDS}
    negative_ttl_seconds = 3600
    allowed_api_host_suffixes = ("ipinfo.io",)

    def manifest_extra(self) -> dict[str, Any]:
        meta = mmdb_metadata_payload()
        return {
            "mmdb": meta,
            "attribution": meta.get("attribution"),
            "local_baseline": mmdb_is_available(),
        }

    def verify_credentials(self, credentials: ProviderCredentials) -> tuple[bool, str]:
        token = (credentials.api_key or "").strip()
        if token:
            return verify_token(token, api_base_url=credentials.api_base_url or None)
        if mmdb_is_available():
            sample = lookup_lite_mmdb("8.8.8.8")
            if sample is None:
                return True, "Local Lite MMDB available (probe IP not in database)"
            return True, "Local Lite MMDB verified (no REST token configured)"
        return False, "Configure local Lite MMDB or provide an IPinfo API token"

    def lookup(self, credentials: ProviderCredentials, ioc: IocSpec) -> ProviderLookupOutcome:
        if ioc.ioc_type != "ip":
            return ProviderLookupOutcome(
                raw_status="error", error_detail="ipinfo supports ip lookups only"
            )
        local = lookup_lite_mmdb(ioc.normalized_value)
        remote: dict[str, Any] | None = None
        rest_tier: str | None = None
        token = (credentials.api_key or "").strip()
        if token and not osint_offline_mode():
            try:
                remote = lookup_ip_auto_route(
                    token, ioc.normalized_value, api_base_url=credentials.api_base_url or None
                )
                rest_tier = detect_rest_tier(remote)
            except IpinfoClientError as exc:
                if local:
                    merged = _merge_records(local, None)
                    result = _result_from_merged(
                        self.provider_id,
                        ioc,
                        merged,
                        source_layers=["mmdb"],
                    )
                    result.extra["rest_error"] = exc.message
                    return ProviderLookupOutcome(raw_status="ok", result=result)
                if exc.code == "ipinfo_not_found":
                    return ProviderLookupOutcome(raw_status="not_found")
                if exc.code == "ipinfo_rate_limited":
                    return ProviderLookupOutcome(
                        raw_status="rate_limited",
                        retry_after_seconds=exc.retry_after or 60,
                    )
                return ProviderLookupOutcome(raw_status="error", error_detail=exc.message)

        if not local and not remote:
            return ProviderLookupOutcome(raw_status="not_found")

        layers: list[str] = []
        if local:
            layers.append("mmdb")
        if remote:
            layers.append("rest")
        merged = _merge_records(local, remote)
        result = _result_from_merged(
            self.provider_id,
            ioc,
            merged,
            source_layers=layers,
            rest_tier=rest_tier,
        )
        return ProviderLookupOutcome(raw_status="ok", result=result)

    def lookup_batch(
        self,
        credentials: ProviderCredentials,
        iocs: list[IocSpec],
    ) -> list[ProviderLookupOutcome]:
        ips = [ioc for ioc in iocs if ioc.ioc_type == "ip"]
        if not ips:
            return [
                ProviderLookupOutcome(raw_status="error", error_detail="no ip iocs") for _ in iocs
            ]
        token = (credentials.api_key or "").strip()
        batch_map: dict[str, dict[str, Any]] = {}
        if token and not osint_offline_mode() and len(ips) <= BATCH_MAX:
            try:
                batch_map = lookup_batch(
                    token,
                    [i.normalized_value for i in ips],
                    api_base_url=credentials.api_base_url or None,
                )
            except IpinfoClientError as exc:
                if exc.code == "ipinfo_rate_limited":
                    return [
                        ProviderLookupOutcome(
                            raw_status="rate_limited",
                            retry_after_seconds=exc.retry_after or 60,
                        )
                        for _ in iocs
                    ]

        outcomes: list[ProviderLookupOutcome] = []
        for ioc in iocs:
            if ioc.ioc_type != "ip":
                outcomes.append(
                    ProviderLookupOutcome(raw_status="error", error_detail="unsupported ioc_type")
                )
                continue
            local = lookup_lite_mmdb(ioc.normalized_value)
            remote = batch_map.get(ioc.normalized_value)
            if not local and not remote:
                outcomes.append(ProviderLookupOutcome(raw_status="not_found"))
                continue
            layers = []
            if local:
                layers.append("mmdb")
            if remote:
                layers.append("rest")
            merged = _merge_records(local, remote)
            tier = detect_rest_tier(remote) if remote else None
            outcomes.append(
                ProviderLookupOutcome(
                    raw_status="ok",
                    result=_result_from_merged(
                        self.provider_id,
                        ioc,
                        merged,
                        source_layers=layers,
                        rest_tier=tier,
                    ),
                )
            )
        return outcomes
