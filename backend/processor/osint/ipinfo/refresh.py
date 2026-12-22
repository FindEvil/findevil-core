"""Download / refresh IPinfo Lite MMDB (mirror SHA-256 verify or BYO Bearer token)."""

from __future__ import annotations

import hashlib
import logging
import urllib.error
import urllib.request
from datetime import date
from typing import Any

from django.conf import settings

from processor.osint.egress import osint_offline_mode
from processor.osint.http_client import OsintOfflineError
from processor.osint.ipinfo.mmdb import install_mmdb_bytes

logger = logging.getLogger(__name__)

IPINFO_DATA_MMDB_URL = "https://ipinfo.io/data/ipinfo_lite.mmdb"


def _download_bytes(url: str, *, headers: dict[str, str] | None = None) -> bytes:
    if osint_offline_mode():
        raise OsintOfflineError("OSINT offline mode is enabled.")
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "FindEvil-OSINT/1.0",
            **(headers or {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=120.0) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise ValueError(f"MMDB download failed (HTTP {exc.code}).") from exc
    except Exception as exc:
        raise ValueError(f"MMDB download failed: {type(exc).__name__}.") from exc


def refresh_from_mirror() -> dict[str, Any]:
    mirror = (getattr(settings, "OSINT_IPINFO_LITE_MIRROR_URL", None) or "").strip()
    expected_sha = (
        (getattr(settings, "OSINT_IPINFO_LITE_MIRROR_SHA256", None) or "").strip().lower()
    )
    if not mirror:
        raise ValueError("OSINT_IPINFO_LITE_MIRROR_URL is not configured.")
    data = _download_bytes(mirror)
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha and digest != expected_sha:
        raise ValueError("Downloaded MMDB SHA-256 does not match OSINT_IPINFO_LITE_MIRROR_SHA256.")
    path = install_mmdb_bytes(data, source="mirror", sha256_hex=digest)
    return {"path": str(path), "sha256_hex": digest, "source": "mirror"}


def refresh_from_ipinfo_token(token: str) -> dict[str, Any]:
    if not (token or "").strip():
        raise ValueError("IPinfo token is required.")
    data = _download_bytes(
        IPINFO_DATA_MMDB_URL,
        headers={"Authorization": f"Bearer {token.strip()}"},
    )
    digest = hashlib.sha256(data).hexdigest()
    path = install_mmdb_bytes(data, source="ipinfo", sha256_hex=digest, dataset_date=date.today())
    return {"path": str(path), "sha256_hex": digest, "source": "ipinfo"}
