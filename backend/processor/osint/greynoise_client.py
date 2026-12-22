"""GreyNoise API client (Community + v3 IP lookup; key header auth only)."""

from __future__ import annotations

import logging
from typing import Any

from processor.osint.egress import assert_allowed_https_base_url
from processor.osint.http_client import OsintHttpResponse, osint_http_request

logger = logging.getLogger(__name__)

DEFAULT_GREYNOISE_API_BASE = "https://api.greynoise.io"
GREYNOISE_ALLOWED_HOST_SUFFIXES = ("greynoise.io",)
VERIFY_PROBE_IP = "8.8.8.8"
BULK_MAX_IPS = 10_000

TIER_COMMUNITY = "community"
TIER_ENTERPRISE = "enterprise"
TIER_UNKNOWN = "unknown"


class GreyNoiseClientError(Exception):
    def __init__(self, code: str, message: str = "", *, http_status: int | None = None):
        self.code = code
        self.message = message or code
        self.http_status = http_status
        super().__init__(self.message)


def assert_allowed_greynoise_api_base_url(url: str | None) -> str:
    raw = (url or DEFAULT_GREYNOISE_API_BASE).strip().rstrip("/")
    return assert_allowed_https_base_url(raw, allowed_host_suffixes=GREYNOISE_ALLOWED_HOST_SUFFIXES)


def _base_url(url: str | None) -> str:
    return assert_allowed_greynoise_api_base_url(url)


def _auth_headers(api_key: str) -> dict[str, str]:
    return {"key": (api_key or "").strip()}


def _interpret_response(resp: OsintHttpResponse) -> OsintHttpResponse:
    if resp.status == 429:
        raise GreyNoiseClientError(
            "greynoise_rate_limited",
            "GreyNoise rate limit exceeded",
            http_status=429,
        )
    if resp.status == 401:
        raise GreyNoiseClientError(
            "greynoise_unauthorized",
            "GreyNoise rejected the API key",
            http_status=401,
        )
    return resp


def detect_api_tier(api_key: str, api_base_url: str | None = None) -> str:
    """Probe enterprise vs Community endpoints; never assumes tier without a live response."""
    base = _base_url(api_base_url)
    ent_url = f"{base}/v3/ip/{VERIFY_PROBE_IP}"
    ent = osint_http_request(
        method="GET",
        url=ent_url,
        headers=_auth_headers(api_key),
    )
    if ent.status == 200:
        return TIER_ENTERPRISE
    if ent.status in (402, 403):
        comm_url = f"{base}/v3/community/{VERIFY_PROBE_IP}"
        comm = osint_http_request(
            method="GET",
            url=comm_url,
            headers=_auth_headers(api_key),
        )
        if comm.status in (200, 404):
            return TIER_COMMUNITY
    if ent.status == 404:
        return TIER_ENTERPRISE
    comm_url = f"{base}/v3/community/{VERIFY_PROBE_IP}"
    comm = osint_http_request(
        method="GET",
        url=comm_url,
        headers=_auth_headers(api_key),
    )
    if comm.status in (200, 404):
        return TIER_COMMUNITY
    if ent.status == 401 or comm.status == 401:
        raise GreyNoiseClientError("greynoise_unauthorized", http_status=401)
    return TIER_UNKNOWN


def verify_api_key(api_key: str, api_base_url: str | None = None) -> tuple[bool, str]:
    """Harmless probe against GreyNoise (8.8.8.8). 404 means key is valid, no GN data."""
    if not (api_key or "").strip():
        return False, "api_key is required"
    try:
        tier = detect_api_tier(api_key, api_base_url)
    except GreyNoiseClientError as exc:
        if exc.code == "greynoise_rate_limited":
            return False, "GreyNoise rate limit exceeded; retry later."
        return False, exc.message
    except Exception:
        logger.exception("GreyNoise credential verify failed")
        return False, "Could not reach GreyNoise API."
    if tier == TIER_UNKNOWN:
        return False, "Could not determine GreyNoise API tier for this key."
    label = "Community" if tier == TIER_COMMUNITY else "Enterprise"
    return True, f"GreyNoise {label} key verified (probe {VERIFY_PROBE_IP})."


def community_ip_lookup(
    api_key: str,
    ip: str,
    *,
    api_base_url: str | None = None,
) -> dict[str, Any] | None:
    base = _base_url(api_base_url)
    url = f"{base}/v3/community/{ip}"
    resp = _interpret_response(
        osint_http_request(method="GET", url=url, headers=_auth_headers(api_key))
    )
    if resp.status == 404:
        return None
    if resp.status != 200:
        raise GreyNoiseClientError(
            "greynoise_error",
            f"GreyNoise Community lookup failed ({resp.status})",
            http_status=resp.status,
        )
    return resp.data or {}


def enterprise_ip_lookup(
    api_key: str,
    ip: str,
    *,
    api_base_url: str | None = None,
    quick: bool = False,
) -> dict[str, Any] | None:
    base = _base_url(api_base_url)
    suffix = "?quick=true" if quick else ""
    url = f"{base}/v3/ip/{ip}{suffix}"
    resp = osint_http_request(method="GET", url=url, headers=_auth_headers(api_key))
    if resp.status == 429:
        raise GreyNoiseClientError(
            "greynoise_rate_limited",
            http_status=429,
        )
    if resp.status == 401:
        raise GreyNoiseClientError("greynoise_unauthorized", http_status=401)
    if resp.status == 404:
        return None
    if resp.status in (402, 403):
        raise GreyNoiseClientError(
            "greynoise_enterprise_forbidden",
            http_status=resp.status,
        )
    if resp.status != 200:
        raise GreyNoiseClientError(
            "greynoise_error",
            f"GreyNoise IP lookup failed ({resp.status})",
            http_status=resp.status,
        )
    return resp.data or {}


def enterprise_ip_bulk_lookup(
    api_key: str,
    ips: list[str],
    *,
    api_base_url: str | None = None,
) -> list[dict[str, Any]]:
    if not ips:
        return []
    if len(ips) > BULK_MAX_IPS:
        raise GreyNoiseClientError("greynoise_bulk_limit", "Bulk lookup exceeds 10,000 IPs")
    base = _base_url(api_base_url)
    url = f"{base}/v3/ip"
    resp = osint_http_request(
        method="POST",
        url=url,
        headers=_auth_headers(api_key),
        json_body={"ips": ips},
        timeout=30.0,
    )
    if resp.status == 429:
        raise GreyNoiseClientError("greynoise_rate_limited", http_status=429)
    if resp.status in (402, 403):
        raise GreyNoiseClientError("greynoise_enterprise_forbidden", http_status=resp.status)
    if resp.status != 200:
        raise GreyNoiseClientError(
            "greynoise_error",
            f"GreyNoise bulk lookup failed ({resp.status})",
            http_status=resp.status,
        )
    parsed = resp.data or {}
    if isinstance(parsed, dict) and "data" in parsed:
        data = parsed.get("data")
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
    if isinstance(parsed, list):
        return [x for x in parsed if isinstance(x, dict)]
    return []
