"""VirusTotal API client (org-scoped key; hash lookup only)."""

from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request
from datetime import datetime
from datetime import timezone as dt_timezone
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

DEFAULT_VT_API_BASE = "https://www.virustotal.com/api/v3"

# Commercial RMM / remote-support names that must not end a ransomware hunt.
_RMM_NAME_MARKERS = (
    "screenconnect",
    "connectwise",
    "anydesk",
    "teamviewer",
    "splashtop",
    "atera",
    "ninjarmm",
    "ninja rmm",
    "datto",
    "meshagent",
    "mesh central",
    "logmein",
    "bomgar",
    "beyondtrust",
    "rustdesk",
    "supremo",
    "kaseya",
    "syncro",
    "pulseway",
)

_OFFENSIVE_TOOL_RE = re.compile(
    r"(?i)\b("
    r"invoke-?wmiexec|wmiexec|invoke-?thehash|invoke-?smbexec|mimikatz|"
    r"cobalt\s*strike|metasploit|powersploit|covenant|sliver|impacket|rubeus|"
    r"sharphound|sharpview|sharpexec|sharpup|sharpdpapi|"
    r"lazagne|nanodump|hacktool"
    r")\b"
)


class VirusTotalClientError(Exception):
    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(self.message)


def normalize_vt_base_url(url: str | None) -> str:
    raw = (url or DEFAULT_VT_API_BASE).strip().rstrip("/")
    if raw.endswith("/api/v3"):
        return raw
    if raw.endswith("/api"):
        return f"{raw}/v3"
    return raw or DEFAULT_VT_API_BASE


def assert_allowed_vt_api_base_url(url: str | None) -> str:
    """Normalize and restrict api_base_url to official VirusTotal HTTPS hosts."""
    base = normalize_vt_base_url(url)
    parsed = urlparse(base)
    if parsed.scheme != "https":
        raise ValueError("api_base_url must use HTTPS.")
    if parsed.username or parsed.password:
        raise ValueError("api_base_url must not include credentials.")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or not (host == "virustotal.com" or host.endswith(".virustotal.com")):
        raise ValueError("api_base_url must be a VirusTotal API host.")
    return base


def _request(
    *,
    method: str,
    url: str,
    api_key: str,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any] | None, str]:
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "FindEvil-OSINT/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status = getattr(resp, "status", 200) or 200
            try:
                data = json.loads(body) if body else {}
            except json.JSONDecodeError:
                data = None
            return int(status), data if isinstance(data, dict) else None, body
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        data = None
        try:
            parsed = json.loads(body) if body else None
            if isinstance(parsed, dict):
                data = parsed
        except json.JSONDecodeError:
            pass
        return int(exc.code), data, body
    except Exception as exc:
        logger.debug("VirusTotal request failed: %s", type(exc).__name__)
        raise VirusTotalClientError("virustotal_error", "VirusTotal request failed") from exc


def verify_api_key(api_key: str, api_base_url: str | None = None) -> tuple[bool, str]:
    """Live probe: GET /users/me. Returns (ok, detail)."""
    key = (api_key or "").strip()
    if not key:
        return False, "api_key is required."
    base = assert_allowed_vt_api_base_url(api_base_url)
    status, data, _body = _request(method="GET", url=f"{base}/users/me", api_key=key)
    if status == 200:
        return True, "VirusTotal API key accepted."
    if status in (401, 403):
        return False, "VirusTotal rejected the API key (unauthorized)."
    if status == 429:
        return False, "VirusTotal rate limit reached; try again later."
    detail = ""
    if isinstance(data, dict):
        err = data.get("error") if isinstance(data.get("error"), dict) else {}
        detail = str(err.get("message") or "")[:300]
    return False, detail or f"VirusTotal probe failed (HTTP {status})."


def lookup_file_hash(
    api_key: str,
    sha256: str,
    api_base_url: str | None = None,
) -> dict[str, Any]:
    """
    Compact file report for a SHA256.

    Raises VirusTotalClientError with code virustotal_not_found / rate_limited / error.
    """
    key = (api_key or "").strip()
    digest = (sha256 or "").strip().lower()
    if not key:
        raise VirusTotalClientError("virustotal_not_configured")
    if not digest or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise VirusTotalClientError("validation_error", "sha256 must be 64 hex characters")

    base = assert_allowed_vt_api_base_url(api_base_url)
    status, data, _body = _request(method="GET", url=f"{base}/files/{digest}", api_key=key)
    if status == 404:
        raise VirusTotalClientError("virustotal_not_found", "Hash not found on VirusTotal")
    if status == 429:
        raise VirusTotalClientError("virustotal_rate_limited", "VirusTotal rate limited")
    if status in (401, 403):
        raise VirusTotalClientError("virustotal_error", "VirusTotal unauthorized")
    if status != 200 or not isinstance(data, dict):
        raise VirusTotalClientError("virustotal_error", f"VirusTotal HTTP {status}")

    attrs = (data.get("data") or {}).get("attributes") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    stats = attrs.get("last_analysis_stats") or {}
    if not isinstance(stats, dict):
        stats = {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    undetected = int(stats.get("undetected") or 0)
    harmless = int(stats.get("harmless") or 0)
    total = malicious + suspicious + undetected + harmless
    names = [str(n) for n in (attrs.get("names") or []) if n][:8]
    meaningful = str(attrs.get("meaningful_name") or "").strip()
    popular = attrs.get("popular_threat_classification")
    popular_label = None
    if isinstance(popular, dict):
        popular_label = popular.get("suggested_threat_label") or popular.get(
            "popular_threat_category"
        )
        if isinstance(popular_label, list) and popular_label:
            popular_label = popular_label[0]
        if popular_label is not None:
            popular_label = str(popular_label)[:200]

    engines: list[str] = []
    results = attrs.get("last_analysis_results") or {}
    if isinstance(results, dict):
        for engine, row in results.items():
            if not isinstance(row, dict):
                continue
            if row.get("category") in ("malicious", "suspicious") and row.get("result"):
                engines.append(f"{engine}:{row.get('result')}")
            if len(engines) >= 8:
                break

    permalink = f"https://www.virustotal.com/gui/file/{digest}/detection"
    first_seen = None
    first_submission = attrs.get("first_submission_date")
    if isinstance(first_submission, (int, float)) and first_submission > 0:
        first_seen = datetime.fromtimestamp(int(first_submission), tz=dt_timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    return {
        "found": True,
        "sha256": digest,
        "meaningful_name": meaningful or None,
        "names": names,
        "popular_threat_classification": popular_label,
        "detection_ratio": f"{malicious + suspicious}/{total}" if total else None,
        "malicious": malicious,
        "suspicious": suspicious,
        "permalink": permalink,
        "first_seen": first_seen,
        "top_engine_labels": engines,
        "type_description": str(attrs.get("type_description") or "")[:120] or None,
    }


def commercial_rmm_search_terms() -> tuple[str, ...]:
    """Phrase list for hunting commercial RMM in indexed evidence (not a skip list)."""
    return _RMM_NAME_MARKERS


def is_commercial_rmm_name(*parts: object) -> bool:
    """True when a filename or VT label is a commercial remote-support product."""
    hay = " ".join(str(p or "") for p in parts).lower()
    return any(marker in hay for marker in _RMM_NAME_MARKERS)


def vt_result_is_known_tooling(report: dict[str, Any] | None) -> bool:
    """True when VT names a known offensive tool — not packed RMM or generic PowerShell."""
    if not isinstance(report, dict) or not report.get("found"):
        return False
    blobs = [
        str(report.get("meaningful_name") or ""),
        str(report.get("popular_threat_classification") or ""),
        *[str(n) for n in (report.get("names") or [])],
    ]
    hay = " ".join(blobs).lower()
    if not hay.strip():
        # Unnamed high-detection samples include packed RMM installers — do not
        # treat that as named offensive tooling that ends the hunt.
        return False
    if is_commercial_rmm_name(*blobs):
        return False
    return bool(_OFFENSIVE_TOOL_RE.search(hay))
