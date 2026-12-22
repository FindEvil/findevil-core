"""CrowdStrike Falcon cloud region catalog and URL helpers."""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

# Named Falcon clouds supported in the connector UI (order is display order).
FALCON_REGION_US_1 = "us-1"
FALCON_REGION_US_2 = "us-2"
FALCON_REGION_EU_1 = "eu-1"
FALCON_REGION_US_GOV_1 = "us-gov-1"
FALCON_REGION_US_GOV_2 = "us-gov-2"
FALCON_REGION_CUSTOM = "custom"

FALCON_REGION_URLS: dict[str, str] = {
    FALCON_REGION_US_1: "https://api.crowdstrike.com",
    FALCON_REGION_US_2: "https://api.us-2.crowdstrike.com",
    FALCON_REGION_EU_1: "https://api.eu-1.crowdstrike.com",
    FALCON_REGION_US_GOV_1: "https://api.laggar.gcw.crowdstrike.com",
    FALCON_REGION_US_GOV_2: "https://api.us-gov-2.crowdstrike.mil",
}

FALCON_REGION_LABELS: dict[str, str] = {
    FALCON_REGION_US_1: "US-1",
    FALCON_REGION_US_2: "US-2",
    FALCON_REGION_EU_1: "EU-1",
    FALCON_REGION_US_GOV_1: "US-GOV-1",
    FALCON_REGION_US_GOV_2: "US-GOV-2",
    FALCON_REGION_CUSTOM: "Custom",
}

FALCON_REGION_CHOICES = [
    (FALCON_REGION_US_1, "US-1"),
    (FALCON_REGION_US_2, "US-2"),
    (FALCON_REGION_EU_1, "EU-1"),
    (FALCON_REGION_US_GOV_1, "US-GOV-1"),
    (FALCON_REGION_US_GOV_2, "US-GOV-2"),
    (FALCON_REGION_CUSTOM, "Custom"),
]

# X-Cs-Region values CrowdStrike may return on OAuth redirect/success.
_CS_REGION_ALIASES: dict[str, str] = {
    "us-1": FALCON_REGION_US_1,
    "us1": FALCON_REGION_US_1,
    "us-2": FALCON_REGION_US_2,
    "us2": FALCON_REGION_US_2,
    "eu-1": FALCON_REGION_EU_1,
    "eu1": FALCON_REGION_EU_1,
    "us-gov-1": FALCON_REGION_US_GOV_1,
    "us-gov1": FALCON_REGION_US_GOV_1,
    "gov-1": FALCON_REGION_US_GOV_1,
    "gov1": FALCON_REGION_US_GOV_1,
    "us-gov-2": FALCON_REGION_US_GOV_2,
    "us-gov2": FALCON_REGION_US_GOV_2,
    "gov-2": FALCON_REGION_US_GOV_2,
    "gov2": FALCON_REGION_US_GOV_2,
}

_ALLOWED_CUSTOM_SUFFIXES = (".crowdstrike.com", ".crowdstrike.mil")


def normalize_falcon_base_url(url: str) -> str:
    """Strip whitespace and trailing slashes from a Falcon API base URL."""
    return (url or "").strip().rstrip("/")


def region_from_cs_header(value: Optional[str]) -> Optional[str]:
    """Map an X-Cs-Region header value to a named region code, if known."""
    if not value:
        return None
    key = value.strip().lower()
    return _CS_REGION_ALIASES.get(key)


def region_code_from_base_url(url: str) -> str:
    """
    Map a stored API base URL to a region code.

    Exact matches against known clouds become that region; anything else is Custom.
    """
    normalized = normalize_falcon_base_url(url).lower()
    if not normalized:
        return FALCON_REGION_US_1
    for code, canonical in FALCON_REGION_URLS.items():
        if normalized == canonical.lower():
            return code
    return FALCON_REGION_CUSTOM


def canonical_url_for_region(region: str) -> Optional[str]:
    """Return the canonical base URL for a named region, or None for custom."""
    if region == FALCON_REGION_CUSTOM:
        return None
    return FALCON_REGION_URLS.get(region)


def validate_custom_falcon_base_url(url: str) -> str:
    """
    Validate a Custom Falcon API base URL.

    Requires https and a crowdstrike.com / crowdstrike.mil host. Returns the
    normalized URL or raises ValueError with a user-facing message.
    """
    normalized = normalize_falcon_base_url(url)
    if not normalized:
        raise ValueError("Custom API base URL is required when region is Custom.")

    parsed = urlparse(normalized)
    if parsed.scheme != "https":
        raise ValueError("Custom Falcon API base URL must use https.")
    if parsed.username or parsed.password:
        raise ValueError("Custom Falcon API base URL must not include credentials.")
    if parsed.path not in ("", "/"):
        raise ValueError(
            "Custom Falcon API base URL must be an origin only (no path). "
            "Example: https://api.us-2.crowdstrike.com"
        )
    if parsed.query or parsed.fragment:
        raise ValueError("Custom Falcon API base URL must not include query or fragment.")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError("Custom Falcon API base URL must use the default HTTPS port.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Custom Falcon API base URL is missing a host.")
    if host in ("crowdstrike.com", "crowdstrike.mil"):
        raise ValueError("Custom Falcon API base URL host is not a Falcon API endpoint.")
    if not any(host.endswith(suffix) for suffix in _ALLOWED_CUSTOM_SUFFIXES):
        raise ValueError(
            "Custom Falcon API base URL host must be a crowdstrike.com or crowdstrike.mil domain."
        )

    return f"https://{host}"


def resolve_falcon_base_url(
    *,
    api_region: Optional[str] = None,
    api_base_url: Optional[str] = None,
) -> tuple[str, str]:
    """
    Resolve (region_code, base_url) from request fields.

    Named regions use the canonical URL. Custom requires a validated base URL.
    When region is omitted, infer from the URL (or default US-1).
    """
    region = (api_region or "").strip().lower() or None
    raw_url = normalize_falcon_base_url(api_base_url or "")

    if not region:
        region = region_code_from_base_url(raw_url) if raw_url else FALCON_REGION_US_1

    if region not in FALCON_REGION_URLS and region != FALCON_REGION_CUSTOM:
        raise ValueError(f"Unknown Falcon region: {region}")

    if region == FALCON_REGION_CUSTOM:
        if not raw_url:
            raise ValueError("api_base_url is required when api_region is custom.")
        return FALCON_REGION_CUSTOM, validate_custom_falcon_base_url(raw_url)

    return region, FALCON_REGION_URLS[region]


def region_label(region: str) -> str:
    """Human-readable label for a region code."""
    return FALCON_REGION_LABELS.get(region, region or "—")
