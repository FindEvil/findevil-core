"""IPinfo REST API client (Bearer auth only; layered on local Lite MMDB)."""

from __future__ import annotations

import json
import logging
from typing import Any

from processor.osint.egress import assert_allowed_https_base_url, osint_offline_mode
from processor.osint.http_client import OsintOfflineError, osint_http_request_json
from processor.osint.ipinfo.mmdb import _normalize_lite_record

logger = logging.getLogger(__name__)

IPINFO_API_HOST_SUFFIX = ("ipinfo.io",)
DEFAULT_IPINFO_API_BASE = "https://api.ipinfo.io"
PROBE_IP = "8.8.8.8"
BATCH_MAX = 1000
REST_CACHE_TTL_SECONDS = 7 * 86400


class IpinfoClientError(Exception):
    def __init__(self, message: str, *, code: str = "ipinfo_error", retry_after: int | None = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.retry_after = retry_after


def pinned_api_base(api_base_url: str | None) -> str:
    raw = (api_base_url or "").strip()
    if not raw:
        return DEFAULT_IPINFO_API_BASE
    return assert_allowed_https_base_url(raw, allowed_host_suffixes=IPINFO_API_HOST_SUFFIX)


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token.strip()}"}


def _parse_privacy_flags(payload: dict[str, Any]) -> dict[str, bool]:
    flags: dict[str, bool] = {}
    privacy = payload.get("privacy")
    if isinstance(privacy, dict):
        for name in ("vpn", "proxy", "tor", "relay", "hosting"):
            if privacy.get(name) is True:
                flags[f"is_{name}"] = True
    for name in ("is_vpn", "is_proxy", "is_tor", "is_relay", "is_hosting"):
        if payload.get(name) is True:
            flags[name] = True
    return flags


def tags_from_payload(payload: dict[str, Any]) -> list[str]:
    tags: list[str] = []
    lite = _normalize_lite_record(payload)
    for key in ("asn", "as_name", "as_domain", "country_code"):
        val = lite.get(key)
        if val:
            tags.append(str(val))
    privacy_flags = _parse_privacy_flags(payload)
    for flag in sorted(privacy_flags):
        if privacy_flags[flag]:
            tags.append(flag)
    return tags[:25]


def detect_rest_tier(sample: dict[str, Any]) -> str:
    """Infer capability tier from response shape (do not assume plan)."""
    if not sample:
        return "unknown"
    if _parse_privacy_flags(sample):
        return "core_or_higher"
    if sample.get("city") or sample.get("region"):
        return "core_or_higher"
    lite_keys = {
        "asn",
        "as_name",
        "as_domain",
        "country_code",
        "country",
        "continent",
        "continent_code",
    }
    if lite_keys.intersection(sample.keys()):
        return "lite"
    return "unknown"


def _ensure_online() -> None:
    if osint_offline_mode():
        raise IpinfoClientError("OSINT offline mode is enabled.", code="offline")


def lookup_ip(token: str, ip: str, *, api_base_url: str | None = None) -> dict[str, Any]:
    _ensure_online()
    base = pinned_api_base(api_base_url)
    safe_ip = ip.strip()
    url = f"{base.rstrip('/')}/lite/{safe_ip}"
    resp = osint_http_request_json(
        method="GET",
        url=url,
        headers=_auth_headers(token),
    )
    if resp.status == 429:
        raise IpinfoClientError(
            "IPinfo rate limit exceeded.",
            code="ipinfo_rate_limited",
            retry_after=resp.retry_after_seconds or 60,
        )
    if resp.status == 404:
        raise IpinfoClientError("IP not found.", code="ipinfo_not_found")
    if resp.status >= 400 or not resp.data:
        raise IpinfoClientError(
            f"IPinfo lookup failed (HTTP {resp.status}).",
            code="ipinfo_error",
        )
    return dict(resp.data)


def lookup_ip_auto_route(token: str, ip: str, *, api_base_url: str | None = None) -> dict[str, Any]:
    """Try full endpoint first; fall back to /lite for Lite tokens."""
    _ensure_online()
    base = pinned_api_base(api_base_url)
    safe_ip = ip.strip()
    for suffix in ("", "/lite"):
        url = f"{base.rstrip('/')}{suffix}/{safe_ip}" if suffix else f"{base.rstrip('/')}/{safe_ip}"
        resp = osint_http_request_json(method="GET", url=url, headers=_auth_headers(token))
        if resp.status == 429:
            raise IpinfoClientError(
                "IPinfo rate limit exceeded.",
                code="ipinfo_rate_limited",
                retry_after=resp.retry_after_seconds or 60,
            )
        if resp.status == 404:
            raise IpinfoClientError("IP not found.", code="ipinfo_not_found")
        if resp.status == 200 and resp.data:
            return dict(resp.data)
    raise IpinfoClientError("IPinfo lookup failed.", code="ipinfo_error")


def lookup_batch(
    token: str,
    ips: list[str],
    *,
    api_base_url: str | None = None,
    use_lite_batch: bool | None = None,
) -> dict[str, dict[str, Any]]:
    if not ips:
        return {}
    if len(ips) > BATCH_MAX:
        raise IpinfoClientError(
            f"Batch limit is {BATCH_MAX} IPs per request.",
            code="ipinfo_batch_too_large",
        )
    _ensure_online()
    base = pinned_api_base(api_base_url)
    body = json.dumps(ips).encode("utf-8")
    paths = ["/batch/lite", "/batch"] if use_lite_batch is not False else ["/batch", "/batch/lite"]
    if use_lite_batch is True:
        paths = ["/batch/lite"]
    last_status = 0
    for path in paths:
        url = f"{base.rstrip('/')}{path}"
        resp = osint_http_request_json(
            method="POST",
            url=url,
            headers={**_auth_headers(token), "Content-Type": "application/json"},
            body=body,
        )
        last_status = resp.status
        if resp.status == 429:
            raise IpinfoClientError(
                "IPinfo rate limit exceeded.",
                code="ipinfo_rate_limited",
                retry_after=resp.retry_after_seconds or 60,
            )
        if resp.status >= 400 or resp.data is None:
            continue
        if isinstance(resp.data, dict):
            return {str(k): v for k, v in resp.data.items() if isinstance(v, dict)}
    raise IpinfoClientError(
        f"IPinfo batch lookup failed (HTTP {last_status}).",
        code="ipinfo_error",
    )


def verify_token(token: str, *, api_base_url: str | None = None) -> tuple[bool, str]:
    """Harmless live probe (public DNS IP only)."""
    if not (token or "").strip():
        return False, "api_key is required for REST API verification"
    try:
        data = lookup_ip_auto_route(token, PROBE_IP, api_base_url=api_base_url)
    except OsintOfflineError:
        return False, "OSINT offline mode is enabled"
    except IpinfoClientError as exc:
        return False, exc.message
    tier = detect_rest_tier(data)
    cc = data.get("country_code") or data.get("country") or "ok"
    return True, f"IPinfo REST API verified ({tier}, probe {PROBE_IP} → {cc})"
