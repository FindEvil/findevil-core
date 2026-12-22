"""Single choke-point egress / privacy checks for outbound OSINT."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from django.conf import settings

from processor.ioc_normalize import normalize_ioc_value

_BLOCKED_DOMAIN_SUFFIXES = (
    ".local",
    ".internal",
    ".lan",
    ".corp",
    ".home.arpa",
)

# Single-label hostnames without a public suffix are treated as internal.
_SINGLE_LABEL_RE = re.compile(r"^[a-z0-9-]+$")

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_AWS_IMDS_V4 = ipaddress.ip_address("169.254.169.254")
_AWS_IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")


def osint_offline_mode() -> bool:
    return bool(getattr(settings, "OSINT_OFFLINE_MODE", False))


def _hostname_from_domain_or_url(ioc_type: str, normalized: str) -> str | None:
    t = (ioc_type or "").strip().lower()
    if t == "domain":
        return normalized.lower().rstrip(".")
    if t == "url":
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower().rstrip(".")
        return host or None
    return None


def is_public_ip_address(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address((ip_str or "").strip())
    except ValueError:
        return False
    if addr in (_AWS_IMDS_V4, _AWS_IMDS_V6):
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if addr in _CGNAT_NET:
        return False
    return True


def is_public_domain_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    if h == "localhost":
        return False
    for suffix in _BLOCKED_DOMAIN_SUFFIXES:
        if h == suffix.lstrip(".") or h.endswith(suffix):
            return False
    if "." not in h and _SINGLE_LABEL_RE.match(h):
        return False
    return True


def egress_allowed_ioc(ioc_type: str, value: str) -> tuple[bool, str]:
    """
    Return (allowed, normalized_value).

    When not allowed, normalized_value is still returned for cache keys.
    """
    t = (ioc_type or "").strip().lower()
    normalized = normalize_ioc_value(t, value)
    if t not in {"ip", "domain", "url", "sha256", "sha1", "md5"}:
        return False, normalized
    if t in ("sha256", "sha1", "md5"):
        return True, normalized
    if t == "ip":
        return is_public_ip_address(normalized), normalized
    host = _hostname_from_domain_or_url(t, normalized)
    if not host:
        return False, normalized
    if is_public_domain_host(host):
        return True, normalized
    return False, normalized


def assert_allowed_https_base_url(url: str, *, allowed_host_suffixes: tuple[str, ...]) -> str:
    """Pin provider API base URL to official HTTPS hosts (suffix allowlist)."""
    raw = (url or "").strip().rstrip("/")
    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise ValueError("api_base_url must use HTTPS.")
    if parsed.username or parsed.password:
        raise ValueError("api_base_url must not include credentials.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("api_base_url host is required.")
    allowed = False
    for suffix in allowed_host_suffixes:
        s = suffix.lower().lstrip(".")
        if host == s or host.endswith("." + s):
            allowed = True
            break
    if not allowed:
        raise ValueError("api_base_url host is not allowed for this provider.")
    return raw
