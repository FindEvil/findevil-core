"""SentinelOne console host normalization, validation, and selection helpers."""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

# Selection codes for the connect UI (no fixed public region list).
SENTINELONE_SELECTION_CONSOLE_URL = "console_url"
SENTINELONE_SELECTION_CUSTOM = "custom"

SENTINELONE_SELECTION_LABELS: dict[str, str] = {
    SENTINELONE_SELECTION_CONSOLE_URL: "Console URL",
    SENTINELONE_SELECTION_CUSTOM: "Custom (advanced)",
}

SENTINELONE_SELECTION_CHOICES = [
    (SENTINELONE_SELECTION_CONSOLE_URL, "Console URL"),
    (SENTINELONE_SELECTION_CUSTOM, "Custom (advanced)"),
]

_ALLOWED_SUFFIXES = (".sentinelone.net", ".sentinelone.com")


def _strip_url(url: str) -> str:
    return (url or "").strip()


def _looks_like_host_only(value: str) -> bool:
    """True when the input is a bare hostname (no scheme)."""
    if value.startswith("//"):
        return False
    if "://" in value:
        return False
    if "/" in value or "?" in value or "#" in value:
        return False
    return bool(value) and "." in value


def _parse_to_parts(raw: str):
    """
    Parse a pasted console URL or hostname into urllib parts.

    Bare hostnames are treated as https://<host>. Protocol-relative inputs
    (leading //) are rejected — they must not silently become https origins.
    """
    text = _strip_url(raw)
    if not text:
        raise ValueError("Console host is required.")
    if text.startswith("//"):
        raise ValueError("SentinelOne console URL must use https.")
    if _looks_like_host_only(text):
        text = f"https://{text}"
    return urlparse(text)


def is_recognized_sentinelone_host(host: str) -> bool:
    """Return True when host is a SentinelOne console hostname."""
    hostname = (host or "").strip().lower().rstrip(".")
    if not hostname:
        return False
    # Require a real hostname label — reject protocol-relative leftovers, paths,
    # or other non-host strings that merely end with a vendor suffix.
    if "/" in hostname or hostname.startswith(".") or " " in hostname:
        return False
    if hostname in ("sentinelone.net", "sentinelone.com"):
        return False
    return any(hostname.endswith(suffix) for suffix in _ALLOWED_SUFFIXES)


def _hostname_from_console_input(raw: str) -> Optional[str]:
    """
    Resolve a pasted value to a hostname, or None if it is not a host/origin.

    URL-like inputs (including protocol-relative //…) go through normalize so
    invalid schemes cannot yield a spoofed region prefix via endswith.
    """
    text = _strip_url(raw)
    if not text:
        return None
    if text.startswith("//") or "://" in text or not _looks_like_host_only(text):
        try:
            return urlparse(normalize_sentinelone_console_url(text)).hostname
        except ValueError:
            return None
    return text.lower().rstrip(".")


def region_prefix_from_host(host: str) -> Optional[str]:
    """
    Extract the region prefix embedded in a console hostname.

    Example: usea1-contoso.sentinelone.net → usea1.
    Returns None when the host is not a recognized SentinelOne host or has
    no hyphenated prefix. Accepts a bare hostname or an https origin.
    """
    hostname = _hostname_from_console_input(host or "")
    if not hostname or not is_recognized_sentinelone_host(hostname):
        return None
    left = hostname.lower().rstrip(".")
    for suffix in _ALLOWED_SUFFIXES:
        if left.endswith(suffix):
            left = left[: -len(suffix)]
            break
    left = left.rstrip(".")
    if not left or "-" not in left:
        return None
    prefix = left.split("-", 1)[0].strip()
    return prefix or None


def normalize_sentinelone_console_url(url: str) -> str:
    """
    Normalize a pasted console URL or hostname to an https origin.

    Strips path, query, fragment, and trailing slash; lowercases the host.
    Does not validate the vendor domain — use validate_* for that.
    """
    parsed = _parse_to_parts(url)
    if not parsed.scheme or parsed.scheme.lower() != "https":
        raise ValueError("SentinelOne console URL must use https.")
    if parsed.username or parsed.password:
        raise ValueError("SentinelOne console URL must not include credentials.")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError("SentinelOne console URL must use the default HTTPS port.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("SentinelOne console URL is missing a host.")

    return f"https://{host}"


def validate_sentinelone_console_url(url: str) -> str:
    """
    Validate a pasted / recognized console URL.

    Requires https, a .sentinelone.net or .sentinelone.com host, no credentials,
    and the default HTTPS port. Returns the normalized origin.
    """
    origin = normalize_sentinelone_console_url(url)
    host = urlparse(origin).hostname or ""
    if not is_recognized_sentinelone_host(host):
        raise ValueError(
            "SentinelOne console host must end in .sentinelone.net or .sentinelone.com."
        )
    return origin


def validate_custom_sentinelone_console_url(url: str, *, is_admin: bool = False) -> str:
    """
    Validate a Custom (advanced) console origin.

    Requires https and rejects credentials-in-URL. Custom is admin-only.
    Unlike the recognized console path, the host need not be a public
    .sentinelone.* domain (proxies / private consoles). Returns the normalized
    origin or raises ValueError with a plain message.
    """
    if not is_admin:
        raise ValueError("Custom (advanced) console hosts are available to admins only.")

    text = _strip_url(url)
    if not text:
        raise ValueError("Custom console host is required when selection is Custom.")

    return normalize_sentinelone_console_url(text)


def selection_from_base_url(base_url: str) -> str:
    """
    Map a stored base_url to a UI selection.

    Recognized SentinelOne hosts → console_url; anything else → Custom.
    There is currently no stored SentinelOne integration data to migrate;
    this helper is for backfill when connectors start saving a base_url.
    """
    text = _strip_url(base_url)
    if not text:
        return SENTINELONE_SELECTION_CUSTOM
    try:
        origin = validate_sentinelone_console_url(text)
    except ValueError:
        return SENTINELONE_SELECTION_CUSTOM
    if is_recognized_sentinelone_host(urlparse(origin).hostname or ""):
        return SENTINELONE_SELECTION_CONSOLE_URL
    return SENTINELONE_SELECTION_CUSTOM


def resolve_sentinelone_console_url(
    *,
    selection: Optional[str] = None,
    console_url: Optional[str] = None,
    is_admin: bool = False,
) -> tuple[str, str]:
    """
    Resolve (selection_code, origin) from request fields.

    console_url selection validates as a recognized SentinelOne host.
    Custom requires an admin and a validated https origin.
    When selection is omitted, infer from the URL.
    """
    code = (selection or "").strip().lower() or None
    raw = _strip_url(console_url or "")

    if not code:
        code = selection_from_base_url(raw) if raw else SENTINELONE_SELECTION_CONSOLE_URL

    if code not in (
        SENTINELONE_SELECTION_CONSOLE_URL,
        SENTINELONE_SELECTION_CUSTOM,
    ):
        raise ValueError(f"Unknown SentinelOne host selection: {code}")

    if code == SENTINELONE_SELECTION_CUSTOM:
        return SENTINELONE_SELECTION_CUSTOM, validate_custom_sentinelone_console_url(
            raw, is_admin=is_admin
        )

    if not raw:
        raise ValueError("Console URL is required.")
    return SENTINELONE_SELECTION_CONSOLE_URL, validate_sentinelone_console_url(raw)


def selection_label(selection: str) -> str:
    """Human-readable label for a selection code."""
    return SENTINELONE_SELECTION_LABELS.get(selection, selection or "—")
