"""IOC type-specific normalization and dedupe keys (Core-safe; no Investigation AI deps)."""

from __future__ import annotations

import re

IOC_TYPES = frozenset(
    {
        "ip",
        "domain",
        "sha256",
        "sha1",
        "md5",
        "username",
        "hostname",
        "url",
        "email",
    }
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Return normalized value used for dedupe (ioc_type, normalized_value)."""
    raw = (value or "").strip()
    if not raw:
        return ""
    t = (ioc_type or "").strip().lower()
    if t == "ip":
        return raw.lower()
    if t == "domain":
        return raw.lower().rstrip(".")
    if t == "hostname":
        return raw.lower().rstrip(".")
    if t == "email":
        return raw.lower()
    if t == "url":
        return raw.strip()
    if t in ("sha256", "sha1", "md5"):
        cleaned = raw.lower().replace(" ", "")
        if cleaned.startswith("0x"):
            cleaned = cleaned[2:]
        return cleaned
    if t == "username":
        if "\\" in raw:
            domain, user = raw.split("\\", 1)
            return f"{domain.lower()}\\{user.lower()}"
        return raw.lower()
    return raw


def _basic_username_ioc_ok(normalized: str) -> bool:
    raw = (normalized or "").strip()
    if not raw or len(raw) > 256:
        return False
    if "\\" in raw:
        domain, _, user = raw.partition("\\")
        if not domain.strip() or not user.strip():
            return False
        if any(tok in domain.lower() for tok in ("control panel", "hkey_", "software\\")):
            return False
    return True


def validate_ioc_shape(ioc_type: str, normalized: str) -> bool:
    """Lightweight shape checks; return False when clearly invalid."""
    t = (ioc_type or "").strip().lower()
    if t not in IOC_TYPES or not normalized:
        return False
    if t == "sha256" and (len(normalized) != 64 or not _HEX_RE.match(normalized)):
        return False
    if t == "sha1" and (len(normalized) != 40 or not _HEX_RE.match(normalized)):
        return False
    if t == "md5" and (len(normalized) != 32 or not _HEX_RE.match(normalized)):
        return False
    if t == "email" and "@" not in normalized:
        return False
    if t == "username" and not _basic_username_ioc_ok(normalized):
        return False
    return True


def dedupe_key(ioc_type: str, value: str) -> tuple[str, str] | None:
    t = (ioc_type or "").strip().lower()
    norm = normalize_ioc_value(t, value)
    if not validate_ioc_shape(t, norm):
        return None
    return (t, norm)
