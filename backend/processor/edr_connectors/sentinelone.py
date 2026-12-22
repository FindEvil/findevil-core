#!/usr/bin/env python3
"""
SentinelOne Management Console API connector.

Org-scoped site binding, write-only API token, GET-only preflight, automatic
token-expiry read, and origin-pinned requests with 429/503 backoff.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime
from datetime import timezone as dt_timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

from ..sentinelone_agent_users import windows_usernames_from_agent
from .base import EDRConnectorBase
from .edr_ip_facts import sentinelone_network_facts

logger = logging.getLogger(__name__)

_API_PREFIX = "/web/api/v2.1"
_MAX_TRIES = 5
_BACKOFF_CAP_SECONDS = 60.0
# SentinelOne rejects limit=5000 with HTTP 400; page at most 1000.
_AGENTS_PAGE_LIMIT = 1000
# Threats/alerts list endpoints also cap near 1000.
_THREATS_PAGE_LIMIT = 1000
_ALERTS_PAGE_LIMIT = 1000
_ACTIVITIES_PAGE_LIMIT = 1000
# Hard cap on threat-file zip downloads (streamed to disk; never load unbounded).
MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES = 512 * 1024 * 1024  # 512 MiB
# Endpoint File Fetch archives (Control tier) — smaller vendor cap than threat pulls.
MAX_ENDPOINT_FETCH_ARCHIVE_DOWNLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB (integrator docs)
# Activity type hints for fetch-file download readiness (confirm on live consoles).
_ACTIVITY_FETCH_READY_TYPES = frozenset({80, 81})
# Default lookback when no activities high-water mark is stored yet.
DEFAULT_ACTIVITIES_LOOKBACK_DAYS = 30

# Read-only GraphQL query for unified alerts (no mutations).
_UNIFIED_ALERTS_QUERY = """
query FindEvilAlerts($first: Int!, $after: String) {
  alerts(first: $first, after: $after) {
    edges {
      node {
        id
        name
        ruleName
        description
        severity
        status
        detectedAt
        agentId
        agentUuid
        computerName
      }
    }
    pageInfo {
      endCursor
      hasNextPage
    }
  }
}
"""

# Feature ids stored in the capability snapshot (content-free).
FEATURE_ENDPOINTS_VIEW = "endpoints_view"
FEATURE_FILE_FETCH = "file_fetch"
FEATURE_ALERTS = "alerts"
FEATURE_ACTIVITIES = "activities"
FEATURE_REMOTE_SHELL = "remote_shell"
FEATURE_REMOTE_OPS_FORENSICS = "remote_ops_forensics"
FEATURE_REMOTE_OPS_SCRIPTS = "remote_ops_scripts"
FEATURE_DEEP_VISIBILITY = "deep_visibility"

STATUS_AVAILABLE = "available"
STATUS_ROLE_LACKS = "role_lacks_permission"
STATUS_LICENSE_LACKS = "license_lacks_feature"
STATUS_UNKNOWN = "unknown"

# Child View titles under the Endpoints RBAC page. Console labels vary by
# version ("View" vs "View Agents"); never treat the parent page title alone
# as a deny — custom roles often have Endpoints page value:false with View:true.
_ENDPOINTS_VIEW_TITLES: Tuple[str, ...] = (
    "View",
    "View Agents",
    "Agent View",
    "Endpoints.View",
    "Endpoints.View Agents",
    "Endpoints.Agent View",
)
_ENDPOINTS_VIEW_ROLE_REASON = (
    "Grant Endpoints → View on the SentinelOne Service User role for this site."
)

_TOKEN_INVALID_MSG = "token invalid or expired"
_TOKEN_EXPIRED_MSG = "token expired"
_ACCOUNT_SCOPE_MSG = (
    "This API token is account-scoped. Find Evil Core needs a site-scoped Service User token."
)


def _parse_s1_datetime(value: Any) -> Optional[datetime]:
    """Parse SentinelOne ISO timestamps into aware UTC datetimes."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=dt_timezone.utc)
        return value
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt_timezone.utc)
    return parsed


def strip_registration_tokens(payload: Any) -> Any:
    """
    Recursively drop registrationToken keys from vendor JSON.

    Never store, return, or log those values.
    """
    if isinstance(payload, dict):
        return {
            key: strip_registration_tokens(value)
            for key, value in payload.items()
            if key != "registrationToken"
        }
    if isinstance(payload, list):
        return [strip_registration_tokens(item) for item in payload]
    return payload


def classify_403_detail(detail: Optional[str]) -> str:
    """Map SentinelOne 403 detail text to a capability status."""
    text = (detail or "").lower()
    if not text:
        return STATUS_UNKNOWN
    if "scope does not have" in text or "does not have" in text and "feature" in text:
        return STATUS_LICENSE_LACKS
    if (
        "must be explicitly allowed" in text
        or "permission" in text
        or "not allowed" in text
        or "not authorized" in text
    ):
        return STATUS_ROLE_LACKS
    if "feature" in text and ("license" in text or "sku" in text or "tier" in text):
        return STATUS_LICENSE_LACKS
    return STATUS_UNKNOWN


class SentinelOneConnector(EDRConnectorBase):
    """SentinelOne Management Console API connector (site-scoped)."""

    def __init__(
        self,
        base_url: str,
        credentials: Dict[str, str],
        *,
        site_id: Optional[str] = None,
    ):
        """
        Args:
            base_url: Console origin only (https://usea1-contoso.sentinelone.net).
            credentials: Must include api_token.
            site_id: Bound site id; required for list/fetch after save.
        """
        super().__init__(base_url, credentials)
        self.api_token = (credentials.get("api_token") or "").strip()
        self.site_id = (str(site_id).strip() if site_id is not None else "") or None
        self.last_error: Optional[str] = None
        self.last_status_code: Optional[int] = None
        # Track methods used during a preflight run (for GET-only tests).
        self._preflight_methods: List[str] = []
        self._in_preflight = False
        if self.api_token:
            self.session.headers.update({"Authorization": f"ApiToken {self.api_token}"})

    # ------------------------------------------------------------------ request

    def _assert_origin(self, url: str) -> str:
        """Ensure the request stays on the saved console origin (SSRF / Custom)."""
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://{parsed.hostname}".lower() if parsed.hostname else ""
        expected = self.base_url.rstrip("/").lower()
        if not origin or origin != expected:
            raise ValueError(
                f"Refusing SentinelOne request outside saved origin ({self.base_url})."
            )
        return url

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return self._assert_origin(path)
        return self._assert_origin(f"{self.base_url}/{path.lstrip('/')}")

    def _site_params(self, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        out: Dict[str, Any] = dict(params or {})
        if self.site_id:
            out.setdefault("siteIds", self.site_id)
        return out

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Any = None,
        include_site: bool = True,
        timeout: int = 30,
        log_body: bool = False,
    ) -> Tuple[int, Any, Optional[str]]:
        """
        Origin-pinned request with 429/503 Retry-After / backoff (max 5 tries).

        Returns (status_code, json_or_none, detail_message).
        Never logs Authorization or request bodies that may contain the token.
        """
        method_u = method.upper()
        if self._in_preflight:
            self._preflight_methods.append(method_u)

        if path.startswith("http://") or path.startswith("https://"):
            url = self._url(path)
        elif path.startswith(_API_PREFIX) or path.startswith("/web/"):
            url = self._url(path)
        else:
            url = self._url(f"{_API_PREFIX}/{path.lstrip('/')}")

        req_params = self._site_params(params) if include_site else dict(params or {})
        detail: Optional[str] = None
        last_status = 0
        body: Any = None

        for attempt in range(1, _MAX_TRIES + 1):
            try:
                response = self.session.request(
                    method_u,
                    url,
                    params=req_params or None,
                    json=json_body,
                    timeout=timeout,
                )
            except requests.exceptions.RequestException as exc:
                # Never include request kwargs (may hold the token).
                self.last_error = "SentinelOne request failed."
                self.last_status_code = 0
                logger.warning(
                    "SentinelOne %s %s failed (attempt %s): %s",
                    method_u,
                    urlparse(url).path,
                    attempt,
                    type(exc).__name__,
                )
                return 0, None, self.last_error

            last_status = response.status_code
            self.last_status_code = last_status

            if last_status in (429, 503) and attempt < _MAX_TRIES:
                retry_after = response.headers.get("Retry-After")
                delay = 2.0 ** (attempt - 1)
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        pass
                delay = min(max(delay, 0.1), _BACKOFF_CAP_SECONDS)
                logger.info(
                    "SentinelOne %s %s returned %s; retrying in %.1fs (%s/%s)",
                    method_u,
                    urlparse(url).path,
                    last_status,
                    delay,
                    attempt,
                    _MAX_TRIES,
                )
                time.sleep(delay)
                continue

            body = None
            detail = None
            try:
                raw = response.json()
                body = strip_registration_tokens(raw)
            except ValueError:
                body = None

            if last_status >= 400:
                detail = self._extract_detail(body, response)
                # Never echo vendor bodies that might echo the token.
                if log_body:
                    logger.warning(
                        "SentinelOne %s %s HTTP %s",
                        method_u,
                        urlparse(url).path,
                        last_status,
                    )
                else:
                    logger.info(
                        "SentinelOne %s %s HTTP %s",
                        method_u,
                        urlparse(url).path,
                        last_status,
                    )

            return last_status, body, detail

        self.last_error = f"SentinelOne request exhausted retries (HTTP {last_status})."
        return last_status, body, self.last_error

    @staticmethod
    def _extract_detail(body: Any, response: requests.Response) -> Optional[str]:
        if isinstance(body, dict):
            errors = body.get("errors")
            if isinstance(errors, list) and errors:
                first = errors[0]
                if isinstance(first, dict):
                    return (
                        first.get("detail")
                        or first.get("title")
                        or first.get("message")
                        or str(first.get("code") or "")
                        or None
                    )
                return str(first)
            data = body.get("data")
            if isinstance(data, dict) and isinstance(data.get("detail"), str):
                return data["detail"]
        text = (response.text or "")[:200]
        return text or None

    # Keep base helpers working for legacy enrich paths.
    def _make_request(self, method: str, endpoint: str, **kwargs) -> Optional[requests.Response]:
        status, _body, _detail = self.request(
            method,
            endpoint,
            params=kwargs.get("params"),
            json_body=kwargs.get("json"),
            include_site=True,
            timeout=kwargs.get("timeout", 30),
        )
        if status and 200 <= status < 300:
            mock = requests.Response()
            mock.status_code = status
            return mock
        return None

    # ----------------------------------------------------------- connection test

    def authenticate(self) -> bool:
        """Compatibility shim: true when test_connection reports connected."""
        result = self.test_connection()
        ok = bool(result.get("ok"))
        self.authenticated = ok
        return ok

    def test_connection(self) -> Dict[str, Any]:
        """
        Connection probe with /user → /agents → /sites fallback.

        A 403 from /user is not a failure when /agents (or /sites) succeeds.
        401 on all probes → token invalid or expired.
        """
        if not self.api_token:
            return {"ok": False, "status": "error", "detail": "API token is required."}

        saw_401 = False
        probes: List[Tuple[str, str, bool]] = [
            (f"{_API_PREFIX}/user", "user", False),
            (f"{_API_PREFIX}/agents", "agents", True),
            (f"{_API_PREFIX}/sites", "sites", False),
        ]
        user_payload: Any = None

        for path, name, use_limit in probes:
            params = {"limit": 1} if use_limit or name == "sites" else None
            status, body, detail = self.request(
                "GET",
                path,
                params=params,
                include_site=bool(self.site_id) and name != "user",
            )
            if status == 401:
                saw_401 = True
                continue
            if status == 200:
                self.authenticated = True
                if name == "user":
                    user_payload = body
                return {
                    "ok": True,
                    "status": "connected",
                    "detail": "connected",
                    "via": name,
                    "user": user_payload,
                }
            if name == "user" and status == 403:
                # Observed with site-scoped service users (code 4030010).
                continue
            if status == 403 and name in ("agents", "sites"):
                continue

        if saw_401:
            return {
                "ok": False,
                "status": "token_invalid_or_expired",
                "detail": _TOKEN_INVALID_MSG,
            }
        return {
            "ok": False,
            "status": "error",
            "detail": self.last_error or "Could not connect to SentinelOne.",
        }

    # --------------------------------------------------------------- token expiry

    def fetch_token_details(self) -> Dict[str, Any]:
        """
        POST api-token-details; store only createdAt / expiresAt semantics.

        On non-200 or missing fields → expiry unknown (does not block connect).
        Never logs the request body (contains the token).
        """
        status, body, detail = self.request(
            "POST",
            f"{_API_PREFIX}/users/api-token-details",
            json_body={"data": self.api_token},
            include_site=False,
            log_body=False,
        )
        if status != 200 or not isinstance(body, dict):
            return {
                "ok": False,
                "status": "expiry_unknown",
                "detail": detail or f"HTTP {status}",
                "token_created_at": None,
                "token_expires_at": None,
            }

        data = body.get("data") if isinstance(body.get("data"), dict) else body
        created = _parse_s1_datetime(data.get("createdAt") if isinstance(data, dict) else None)
        expires = _parse_s1_datetime(data.get("expiresAt") if isinstance(data, dict) else None)
        if expires is None:
            return {
                "ok": False,
                "status": "expiry_unknown",
                "detail": "expiresAt missing",
                "token_created_at": created,
                "token_expires_at": None,
            }
        return {
            "ok": True,
            "status": "ok",
            "detail": None,
            "token_created_at": created,
            "token_expires_at": expires,
        }

    # -------------------------------------------------------------------- sites

    def list_sites(self) -> Dict[str, Any]:
        """
        List sites visible to the token. Rejects account-only scope.

        registrationToken is stripped before return.
        """
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/sites",
            params={"limit": 100},
            include_site=False,
        )
        if status == 401:
            return {"ok": False, "error": _TOKEN_INVALID_MSG, "sites": []}
        if status != 200 or not isinstance(body, dict):
            return {
                "ok": False,
                "error": detail or f"Could not list sites (HTTP {status}).",
                "sites": [],
            }

        data = body.get("data")
        sites_raw: List[Any] = []
        if isinstance(data, dict):
            sites_raw = data.get("sites") or []
            # Account-scope tokens often expose accounts without usable sites.
            if not sites_raw and data.get("accounts"):
                return {
                    "ok": False,
                    "error": _ACCOUNT_SCOPE_MSG,
                    "sites": [],
                    "account_scope": True,
                }
        elif isinstance(data, list):
            sites_raw = data

        sites: List[Dict[str, Any]] = []
        for item in sites_raw:
            if not isinstance(item, dict):
                continue
            cleaned = strip_registration_tokens(item)
            site_id = cleaned.get("id")
            if site_id is None:
                continue
            licenses = cleaned.get("licenses") if isinstance(cleaned.get("licenses"), dict) else {}
            sites.append(
                {
                    "id": str(site_id),
                    "name": cleaned.get("name") or cleaned.get("siteName") or str(site_id),
                    "licenses": strip_registration_tokens(licenses),
                }
            )

        if not sites:
            # No sites and no clear account payload — still treat as unusable.
            return {
                "ok": False,
                "error": _ACCOUNT_SCOPE_MSG,
                "sites": [],
                "account_scope": True,
            }

        return {"ok": True, "sites": sites, "error": None}

    def get_site(self, site_id: str) -> Dict[str, Any]:
        """Fetch one site (licenses) with registrationToken stripped."""
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/sites/{site_id}",
            include_site=False,
        )
        if status != 200 or not isinstance(body, dict):
            # Fallback: list and filter.
            listed = self.list_sites()
            for site in listed.get("sites") or []:
                if str(site.get("id")) == str(site_id):
                    return {"ok": True, "site": site}
            return {"ok": False, "error": detail or f"HTTP {status}", "site": None}
        data = body.get("data") if isinstance(body.get("data"), dict) else body
        cleaned = strip_registration_tokens(data)
        return {
            "ok": True,
            "site": {
                "id": str(cleaned.get("id") or site_id),
                "name": cleaned.get("name") or cleaned.get("siteName") or str(site_id),
                "licenses": strip_registration_tokens(cleaned.get("licenses") or {}),
            },
        }

    # ---------------------------------------------------------------- preflight

    def run_preflight(self) -> Dict[str, Any]:
        """
        GET-only capability preflight for the bound site.

        Classifies features as available / role_lacks_permission /
        license_lacks_feature / unknown. Never POSTs (token-details is outside).
        """
        if not self.site_id:
            return {
                "ok": False,
                "error": "site_id is required for preflight.",
                "features": [],
                "tier": None,
                "remote_shell_availability": None,
            }

        self._preflight_methods = []
        self._in_preflight = True
        try:
            return self._run_preflight_inner()
        finally:
            self._in_preflight = False

    def _run_preflight_inner(self) -> Dict[str, Any]:
        site_info = self.get_site(self.site_id or "")
        licenses = {}
        tier = None
        remote_shell = None
        if site_info.get("ok") and isinstance(site_info.get("site"), dict):
            licenses = site_info["site"].get("licenses") or {}
            tier = self._tier_from_licenses(licenses)
            remote_shell = self._remote_shell_from_licenses(licenses)

        role_permissions = self._load_role_permissions()
        features: List[Dict[str, Any]] = []

        features.append(
            self._feature(
                FEATURE_ENDPOINTS_VIEW,
                "Endpoints view",
                # Live GET /agents is source of truth: do not short-circuit on a
                # false parent RBAC page or a poisoned multi-role merge (#586).
                self._probe_get(
                    f"{_API_PREFIX}/agents",
                    params={"limit": 1},
                    role_permissions=role_permissions,
                    permission_titles=_ENDPOINTS_VIEW_TITLES,
                    license_hint=True,
                    prefer_live=True,
                    role_denial_reason=_ENDPOINTS_VIEW_ROLE_REASON,
                ),
            )
        )
        features.append(
            self._feature(
                FEATURE_FILE_FETCH,
                "File Fetch",
                self._classify_from_role_or_probe(
                    role_permissions,
                    # Endpoints File Fetch (7a) and Threats → Fetch Threat File (#470).
                    permission_titles=(
                        "File Fetch",
                        "Fetch Threat File",
                        "Endpoints.fileFetch",
                        "fileFetch",
                        "Threats.fetchFile",
                    ),
                    probe_path=None,  # no action probe
                    license_ok=True,
                ),
            )
        )
        features.append(
            self._feature(
                FEATURE_ALERTS,
                "Alerts",
                self._probe_alerts(role_permissions),
            )
        )
        features.append(
            self._feature(
                FEATURE_REMOTE_SHELL,
                "Remote Shell",
                self._status_from_setting(remote_shell, role_permissions, ("Remote Shell",)),
            )
        )
        features.append(
            self._feature(
                FEATURE_REMOTE_OPS_FORENSICS,
                "Remote Ops Forensics",
                self._probe_get(
                    f"{_API_PREFIX}/remote-ops/forensics/profiles",
                    params={"limit": 1},
                    role_permissions=role_permissions,
                    permission_titles=("Remote Ops Forensics", "Forensics"),
                    license_hint=tier is not None and str(tier).lower() == "control",
                    force_license_lack=(tier is not None and str(tier).lower() == "control"),
                ),
            )
        )
        features.append(
            self._feature(
                FEATURE_REMOTE_OPS_SCRIPTS,
                "RemoteOps scripts",
                self._probe_get(
                    f"{_API_PREFIX}/remote-scripts",
                    params={"limit": 1},
                    role_permissions=role_permissions,
                    permission_titles=("Remote Scripts", "RemoteOps"),
                    license_hint=True,
                ),
            )
        )
        features.append(
            self._feature(
                FEATURE_DEEP_VISIBILITY,
                "Deep Visibility",
                self._probe_get(
                    f"{_API_PREFIX}/dv/events",
                    params={"limit": 1},
                    role_permissions=role_permissions,
                    permission_titles=("Deep Visibility", "DV"),
                    license_hint=True,
                ),
            )
        )

        return {
            "ok": True,
            "error": None,
            "tier": tier,
            "remote_shell_availability": remote_shell,
            "features": features,
            "preflight_methods": list(self._preflight_methods),
        }

    @staticmethod
    def _feature(feature_id: str, label: str, classified: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "id": feature_id,
            "label": label,
            "status": classified.get("status", STATUS_UNKNOWN),
            "reason": classified.get("reason"),
            "available": classified.get("status") == STATUS_AVAILABLE,
        }

    @staticmethod
    def _tier_from_licenses(licenses: Dict[str, Any]) -> Optional[str]:
        bundles = licenses.get("bundles") or []
        for bundle in bundles:
            if not isinstance(bundle, dict):
                continue
            for key in ("name", "displayName", "sku", "suite"):
                val = bundle.get(key)
                if val:
                    return str(val)
        return None

    @staticmethod
    def _remote_shell_from_licenses(licenses: Dict[str, Any]) -> Optional[Any]:
        settings_list = licenses.get("settings") or []
        for item in settings_list:
            if not isinstance(item, dict):
                continue
            if item.get("setting") == "remote_shell_availability" or item.get("name") == (
                "remote_shell_availability"
            ):
                return item.get("value", item.get("settingValue"))
            # Some payloads nest as {remote_shell_availability: ...}
        if "remote_shell_availability" in licenses:
            return licenses.get("remote_shell_availability")
        return None

    @staticmethod
    def _or_perm(perms: Dict[str, bool], key: str, enabled: bool) -> None:
        """Merge a permission flag; True wins so multi-role loads cannot false-deny."""
        if not key:
            return
        perms[key] = bool(perms.get(key)) or bool(enabled)

    @staticmethod
    def _truthy_flag(value: Any) -> bool:
        return value in (True, "true", "True", 1, "1", "enabled")

    def _load_role_permissions(self) -> Dict[str, bool]:
        """
        Best-effort role matrix via GET /rbac/roles?siteIds= then /rbac/role/{id}.

        Returns map of lowercase permission title → enabled bool. Child grants
        are stored under both the bare title and ``parent.child`` so console
        labels like ``View`` under Endpoints do not collide with other pages
        without a namespaced lookup. Across roles (and within a role), **True
        wins** — last-write-wins previously let a second site role without View
        overwrite a grant and false-deny Endpoints view (#586 / #573).
        """
        perms: Dict[str, bool] = {}
        status, body, _detail = self.request(
            "GET",
            f"{_API_PREFIX}/rbac/roles",
            params={"limit": 50},
            include_site=True,
        )
        if status != 200 or not isinstance(body, dict):
            return perms
        data = body.get("data")
        roles = (
            data
            if isinstance(data, list)
            else (data.get("roles") if isinstance(data, dict) else [])
        )
        if not isinstance(roles, list):
            return perms
        for role in roles[:5]:
            if not isinstance(role, dict):
                continue
            role_id = role.get("id")
            if role_id is None:
                continue
            r_status, r_body, _ = self.request(
                "GET",
                f"{_API_PREFIX}/rbac/role/{role_id}",
                include_site=False,
            )
            if r_status != 200 or not isinstance(r_body, dict):
                continue
            r_data = r_body.get("data") if isinstance(r_body.get("data"), dict) else r_body
            pages = []
            if isinstance(r_data, dict):
                pages = r_data.get("permissions") or r_data.get("pages") or []
            for page in pages if isinstance(pages, list) else []:
                if not isinstance(page, dict):
                    continue
                title = str(page.get("title") or page.get("name") or "").strip()
                enabled = self._truthy_flag(page.get("value"))
                children = page.get("permissions") or page.get("children") or []
                if not isinstance(children, list):
                    children = []
                # Parent page value alone is recorded for features that key on
                # page titles (Alerts, Remote Shell). Endpoints view probes use
                # child View titles + live GET, not this parent key.
                if title:
                    self._or_perm(perms, title.lower(), enabled)
                for child in children:
                    if not isinstance(child, dict):
                        continue
                    ctitle = str(child.get("title") or child.get("name") or "").strip()
                    cen = self._truthy_flag(child.get("value"))
                    if not ctitle:
                        continue
                    self._or_perm(perms, ctitle.lower(), cen)
                    if title:
                        self._or_perm(perms, f"{title.lower()}.{ctitle.lower()}", cen)
        return perms

    def _role_has(
        self, role_permissions: Dict[str, bool], titles: Tuple[str, ...]
    ) -> Optional[bool]:
        """
        True if *any* listed permission title is enabled.

        SentinelOne splits Endpoints File Fetch and Threats → Fetch Threat File.
        Returning on the first matching title incorrectly denied threat-file
        fetch when endpoint File Fetch was false.
        """
        if not role_permissions:
            return None
        wanted = {title.lower() for title in titles}
        matched = False
        for existing, enabled in role_permissions.items():
            key = existing.lower()
            if key not in wanted and not any(
                key.endswith("." + title.lower()) or title.lower().endswith("." + key)
                for title in titles
            ):
                continue
            matched = True
            if enabled:
                return True
        if matched:
            return False
        return None

    def _classify_from_role_or_probe(
        self,
        role_permissions: Dict[str, bool],
        *,
        permission_titles: Tuple[str, ...],
        probe_path: Optional[str],
        license_ok: bool,
    ) -> Dict[str, Any]:
        role = self._role_has(role_permissions, permission_titles)
        if role is False:
            return {
                "status": STATUS_ROLE_LACKS,
                "reason": "The Service User role does not allow this action.",
            }
        if role is True and license_ok:
            return {"status": STATUS_AVAILABLE, "reason": None}
        if probe_path:
            return self._probe_get(
                probe_path,
                role_permissions=role_permissions,
                permission_titles=permission_titles,
                license_hint=not license_ok,
            )
        if role is True:
            return {"status": STATUS_AVAILABLE, "reason": None}
        return {
            "status": STATUS_UNKNOWN,
            "reason": "Could not confirm this permission from the role matrix.",
        }

    def _status_from_setting(
        self,
        setting_value: Any,
        role_permissions: Dict[str, bool],
        titles: Tuple[str, ...],
    ) -> Dict[str, Any]:
        if setting_value in (False, "false", "False", 0, "0", "disabled", "Disabled"):
            return {
                "status": STATUS_LICENSE_LACKS,
                "reason": "Remote Shell is not enabled for this site license.",
            }
        role = self._role_has(role_permissions, titles)
        if role is False:
            return {
                "status": STATUS_ROLE_LACKS,
                "reason": "The Service User role does not allow Remote Shell.",
            }
        if setting_value in (True, "true", "True", 1, "1", "enabled", "Enabled"):
            if role is False:
                return {
                    "status": STATUS_ROLE_LACKS,
                    "reason": "The Service User role does not allow Remote Shell.",
                }
            return {
                "status": STATUS_AVAILABLE if role is not False else STATUS_UNKNOWN,
                "reason": None
                if role is not False
                else "Remote Shell is licensed; role permission could not be confirmed.",
            }
        if setting_value is None and role is None:
            return {"status": STATUS_UNKNOWN, "reason": "Remote Shell availability is unknown."}
        if role is True:
            return {"status": STATUS_AVAILABLE, "reason": None}
        return {"status": STATUS_UNKNOWN, "reason": "Remote Shell availability is unknown."}

    def _probe_get(
        self,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        role_permissions: Optional[Dict[str, bool]] = None,
        permission_titles: Tuple[str, ...] = (),
        license_hint: bool = False,
        force_license_lack: bool = False,
        prefer_live: bool = False,
        role_denial_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Classify a GET probe.

        When ``prefer_live`` is True (Endpoints view), the HTTP response is the
        source of truth: a role-matrix False must not short-circuit before the
        request. Role titles may still refine the denial message after a 403.
        """
        default_role_reason = (
            role_denial_reason or "The Service User role does not allow this feature."
        )
        if force_license_lack:
            return {
                "status": STATUS_LICENSE_LACKS,
                "reason": "This site license does not include this feature.",
            }
        role = self._role_has(role_permissions or {}, permission_titles)
        if role is False and not prefer_live:
            return {
                "status": STATUS_ROLE_LACKS,
                "reason": default_role_reason,
            }

        status, _body, detail = self.request("GET", path, params=params, include_site=True)
        if status in (200, 201, 204, 400, 404, 422):
            return {"status": STATUS_AVAILABLE, "reason": None}
        if status == 401:
            return {"status": STATUS_UNKNOWN, "reason": _TOKEN_INVALID_MSG}
        if status == 403:
            classified = classify_403_detail(detail)
            if prefer_live:
                # Live GET wins for availability; on 403, prefer explicit role
                # signals (matrix or vendor detail) over license_hint.
                if role is False or classified == STATUS_ROLE_LACKS:
                    return {
                        "status": STATUS_ROLE_LACKS,
                        "reason": detail or default_role_reason,
                    }
                if classified == STATUS_LICENSE_LACKS or license_hint:
                    return {
                        "status": STATUS_LICENSE_LACKS,
                        "reason": detail or "This site license does not include this feature.",
                    }
                return {
                    "status": STATUS_UNKNOWN,
                    "reason": detail or "Access was denied; reason is unclear.",
                }
            if classified == STATUS_LICENSE_LACKS or license_hint:
                return {
                    "status": STATUS_LICENSE_LACKS,
                    "reason": detail or "This site license does not include this feature.",
                }
            if classified == STATUS_ROLE_LACKS:
                return {
                    "status": STATUS_ROLE_LACKS,
                    "reason": detail or default_role_reason,
                }
            return {
                "status": STATUS_UNKNOWN,
                "reason": detail or "Access was denied; reason is unclear.",
            }
        return {"status": STATUS_UNKNOWN, "reason": detail or f"HTTP {status}"}

    def _probe_alerts(self, role_permissions: Dict[str, bool]) -> Dict[str, Any]:
        """Alerts are available if either REST or GraphQL probe succeeds."""
        rest = self._probe_get(
            f"{_API_PREFIX}/cloud-detection/alerts",
            params={"limit": 1},
            role_permissions=role_permissions,
            permission_titles=("Alerts", "Cloud Detection"),
        )
        if rest.get("status") == STATUS_AVAILABLE:
            return rest
        # Unified alerts GraphQL (GET-only introspection / lightweight query is not
        # available; use a GET on the GraphQL path if the vendor exposes one, else
        # leave as secondary unknown without POSTing).
        gql_status, _body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/unifiedalerts",
            params={"limit": 1},
            include_site=True,
        )
        if gql_status in (200, 201, 204, 400, 404, 422):
            return {"status": STATUS_AVAILABLE, "reason": None}
        if rest.get("status") != STATUS_UNKNOWN:
            return rest
        if gql_status == 403:
            return {
                "status": classify_403_detail(detail),
                "reason": detail or "Alerts access was denied.",
            }
        return rest

    # ------------------------------------------------------------- agents / inventory

    @staticmethod
    def _agents_from_body(body: Any) -> List[Dict[str, Any]]:
        """Normalize vendor agents payloads (list or nested dict)."""
        if not isinstance(body, dict):
            return []
        data = body.get("data")
        agents: List[Any] = []
        if isinstance(data, list):
            agents = data
        elif isinstance(data, dict):
            nested = data.get("agents") or data.get("data") or []
            if isinstance(nested, list):
                agents = nested
        return [a for a in agents if isinstance(a, dict)]

    @staticmethod
    def _next_cursor_from_body(body: Any) -> Optional[str]:
        if not isinstance(body, dict):
            return None
        pagination = body.get("pagination")
        if not isinstance(pagination, dict):
            return None
        cursor = pagination.get("nextCursor")
        if cursor is None:
            return None
        text = str(cursor).strip()
        return text or None

    def agents_count(self) -> int:
        """
        GET /agents/count for progress / expected totals.

        Returns 0 when the call fails (caller still pages agents).
        """
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/agents/count",
            include_site=True,
        )
        if status != 200 or not isinstance(body, dict):
            logger.info(
                "SentinelOne agents/count failed (HTTP %s): %s",
                status,
                detail or "unknown",
            )
            return 0
        data = body.get("data")
        if isinstance(data, dict):
            total = data.get("total")
            if total is None:
                total = data.get("totalItems")
            try:
                return int(total or 0)
            except (TypeError, ValueError):
                return 0
        if isinstance(data, (int, float)):
            return int(data)
        return 0

    def iter_agents(self, *, limit: int = _AGENTS_PAGE_LIMIT):
        """
        Yield agent dicts from GET /agents, following pagination.nextCursor.

        Stops when the cursor is empty or a page is shorter than ``limit``.
        ``limit`` is capped at 1000 (vendor rejects 5000).
        """
        page_limit = max(1, min(int(limit or _AGENTS_PAGE_LIMIT), _AGENTS_PAGE_LIMIT))
        cursor: Optional[str] = None

        while True:
            params: Dict[str, Any] = {"limit": page_limit}
            if cursor:
                params["cursor"] = cursor
            status, body, detail = self.request(
                "GET",
                f"{_API_PREFIX}/agents",
                params=params,
                include_site=True,
            )
            if status != 200 or not isinstance(body, dict):
                msg = detail or f"HTTP {status}"
                self.last_error = f"Could not list SentinelOne agents ({msg})."
                raise RuntimeError(self.last_error)

            agents = self._agents_from_body(body)
            for agent in agents:
                yield agent

            next_cursor = self._next_cursor_from_body(body)
            if not next_cursor:
                break
            if len(agents) < page_limit:
                break
            cursor = next_cursor

    def list_all_agents(self, *, limit: int = _AGENTS_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Materialize the full agent inventory (cursor paging)."""
        return list(self.iter_agents(limit=limit))

    def agent_to_standard_info(self, agent: Dict[str, Any]) -> Dict[str, Any]:
        """Map a SentinelOne agent record into the shared EDR system-info shape."""
        agent_id = str(agent.get("id") or "").strip()
        uuid = str(agent.get("uuid") or "").strip()
        facts = sentinelone_network_facts(agent)
        base = self._standardize_system_info(
            {
                "hostname": agent.get("computerName") or "",
                "os_version": agent.get("osVersion") or "",
                "os_display_name": agent.get("osName") or "",
                "ip_addresses": facts["ip_addresses"],
                "domain": agent.get("domain") or "",
                "system_id": agent_id,
                "last_seen": agent.get("lastActiveDate") or "",
                "status": agent.get("agentStatus") or "",
            }
        )
        base["network_interfaces"] = facts["network_interfaces"]
        base["ip_roles"] = facts["ip_roles"]
        windows_users, primary_user = windows_usernames_from_agent(agent)
        base.update(
            {
                "os_type": agent.get("osType") or "",
                "os_arch": agent.get("osArch") or "",
                "agent_uuid": uuid,
                "agent_version": agent.get("agentVersion") or "",
                "network_status": agent.get("networkStatus") or "",
                "is_active": agent.get("isActive"),
                "is_decommissioned": bool(agent.get("isDecommissioned")),
                "windows_usernames": windows_users,
                "primary_windows_username": primary_user or "",
            }
        )
        return base

    def get_system_info(self, system_identifier: str) -> Dict[str, Any]:
        """Fetch system information for a hostname or IP (site-scoped)."""
        try:
            status, body, _ = self.request(
                "GET",
                f"{_API_PREFIX}/agents",
                params={"computerName": system_identifier, "limit": 1},
                include_site=True,
            )
            if status != 200 or not isinstance(body, dict):
                status, body, _ = self.request(
                    "GET",
                    f"{_API_PREFIX}/agents",
                    params={
                        "networkInterfaceInet__contains": system_identifier,
                        "limit": 1,
                    },
                    include_site=True,
                )
            if status != 200 or not isinstance(body, dict):
                return {}

            agents = self._agents_from_body(body)
            if not agents:
                return {}
            return self.agent_to_standard_info(agents[0])
        except Exception:
            logger.exception("Error fetching SentinelOne system info")
            return {}

    def _extract_ip_addresses(self, agent: Dict[str, Any]) -> List[str]:
        """Flatten agent IP fields. Never store ``str(list)``."""
        return sentinelone_network_facts(agent)["ip_addresses"]

    # ------------------------------------------------------- threats / alerts

    @staticmethod
    def _list_items_from_body(body: Any, *keys: str) -> List[Dict[str, Any]]:
        """Normalize list payloads that may nest under data / named keys."""
        if not isinstance(body, dict):
            return []
        data = body.get("data")
        items: List[Any] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for key in keys:
                nested = data.get(key)
                if isinstance(nested, list):
                    items = nested
                    break
            if not items:
                nested = data.get("data")
                if isinstance(nested, list):
                    items = nested
        return [item for item in items if isinstance(item, dict)]

    def iter_threats(self, *, limit: int = _THREATS_PAGE_LIMIT):
        """
        Yield threat dicts from GET /threats (cursor paging, read-only).

        Never mutates threat status/verdicts.
        """
        page_limit = max(1, min(int(limit or _THREATS_PAGE_LIMIT), _THREATS_PAGE_LIMIT))
        cursor: Optional[str] = None

        while True:
            params: Dict[str, Any] = {"limit": page_limit}
            if cursor:
                params["cursor"] = cursor
            status, body, detail = self.request(
                "GET",
                f"{_API_PREFIX}/threats",
                params=params,
                include_site=True,
            )
            if status != 200 or not isinstance(body, dict):
                msg = detail or f"HTTP {status}"
                self.last_error = f"Could not list SentinelOne threats ({msg})."
                raise RuntimeError(self.last_error)

            threats = self._list_items_from_body(body, "threats")
            for threat in threats:
                yield threat

            next_cursor = self._next_cursor_from_body(body)
            if not next_cursor:
                break
            if len(threats) < page_limit:
                break
            cursor = next_cursor

    def list_all_threats(self, *, limit: int = _THREATS_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """Materialize all threats for the bound site."""
        return list(self.iter_threats(limit=limit))

    def _iter_cloud_detection_alerts(self, *, limit: int = _ALERTS_PAGE_LIMIT):
        """Yield alerts from GET /cloud-detection/alerts when permitted."""
        page_limit = max(1, min(int(limit or _ALERTS_PAGE_LIMIT), _ALERTS_PAGE_LIMIT))
        cursor: Optional[str] = None

        while True:
            params: Dict[str, Any] = {"limit": page_limit}
            if cursor:
                params["cursor"] = cursor
            status, body, detail = self.request(
                "GET",
                f"{_API_PREFIX}/cloud-detection/alerts",
                params=params,
                include_site=True,
            )
            if status == 403:
                # Caller should have probed first; stop without treating as hard error.
                self.last_error = detail or "cloud-detection alerts forbidden"
                return
            if status != 200 or not isinstance(body, dict):
                msg = detail or f"HTTP {status}"
                self.last_error = f"Could not list SentinelOne alerts ({msg})."
                raise RuntimeError(self.last_error)

            alerts = self._list_items_from_body(body, "alerts")
            for alert in alerts:
                enriched = dict(alert)
                enriched.setdefault("_source", "cloud_detection")
                yield enriched

            next_cursor = self._next_cursor_from_body(body)
            if not next_cursor:
                break
            if len(alerts) < page_limit:
                break
            cursor = next_cursor

    def _iter_unified_alerts_graphql(self, *, limit: int = _ALERTS_PAGE_LIMIT):
        """
        Yield alerts from POST /unifiedalerts/graphql (read-only query).

        POST is used only for a query document — no mutations.
        """
        page_limit = max(1, min(int(limit or _ALERTS_PAGE_LIMIT), _ALERTS_PAGE_LIMIT))
        after: Optional[str] = None

        while True:
            variables: Dict[str, Any] = {"first": page_limit}
            if after:
                variables["after"] = after
            status, body, detail = self.request(
                "POST",
                f"{_API_PREFIX}/unifiedalerts/graphql",
                json_body={"query": _UNIFIED_ALERTS_QUERY, "variables": variables},
                include_site=True,
            )
            if status != 200 or not isinstance(body, dict):
                msg = detail or f"HTTP {status}"
                self.last_error = f"Could not list SentinelOne unified alerts ({msg})."
                raise RuntimeError(self.last_error)

            data = body.get("data") if isinstance(body.get("data"), dict) else {}
            alerts_block = data.get("alerts") if isinstance(data, dict) else {}
            edges = []
            if isinstance(alerts_block, dict):
                edges = alerts_block.get("edges") or []
            page_info = (
                alerts_block.get("pageInfo") if isinstance(alerts_block, dict) else {}
            ) or {}

            count = 0
            for edge in edges if isinstance(edges, list) else []:
                if not isinstance(edge, dict):
                    continue
                node = edge.get("node")
                if not isinstance(node, dict):
                    continue
                enriched = dict(node)
                enriched.setdefault("_source", "unified_alerts")
                # Flatten agent fields for the OCSF mapper.
                if "agentDetectionInfo" not in enriched and (
                    enriched.get("agentId") or enriched.get("computerName")
                ):
                    enriched["agentDetectionInfo"] = {
                        "agentId": enriched.get("agentId"),
                        "agentUuid": enriched.get("agentUuid"),
                        "name": enriched.get("computerName"),
                    }
                yield enriched
                count += 1

            has_next = bool(page_info.get("hasNextPage")) if isinstance(page_info, dict) else False
            end_cursor = (
                str(page_info.get("endCursor") or "").strip() if isinstance(page_info, dict) else ""
            )
            if not has_next or not end_cursor:
                break
            if count < page_limit:
                break
            after = end_cursor

    def list_all_alerts(self, *, limit: int = _ALERTS_PAGE_LIMIT) -> List[Dict[str, Any]]:
        """
        Materialize alerts: prefer REST cloud-detection; fall back to GraphQL.

        Read-only. Never posts containment / response actions.
        """
        status, _body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/cloud-detection/alerts",
            params={"limit": 1},
            include_site=True,
        )
        if status == 200:
            return list(self._iter_cloud_detection_alerts(limit=limit))
        if status == 403:
            return list(self._iter_unified_alerts_graphql(limit=limit))
        msg = detail or f"HTTP {status}"
        self.last_error = f"Could not list SentinelOne alerts ({msg})."
        raise RuntimeError(self.last_error)

    def iter_alerts(self, *, limit: int = _ALERTS_PAGE_LIMIT):
        """Yield alerts from the best available read-only source."""
        yield from self.list_all_alerts(limit=limit)

    # ------------------------------------------------------------- activities

    @staticmethod
    def format_created_at_gte(value: datetime) -> str:
        """Format an aware datetime for SentinelOne ``createdAt__gte`` query params."""
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt_timezone.utc)
        else:
            value = value.astimezone(dt_timezone.utc)
        # Microseconds + Z match common Management Console filter examples.
        return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond:06d}Z"

    def get_activity_types(self) -> Dict[int, str]:
        """
        GET /activities/types → map activityType id → action name.

        Cached on the connector instance for the duration of a sync.
        """
        cached = getattr(self, "_activity_types_cache", None)
        if isinstance(cached, dict):
            return cached

        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/activities/types",
            include_site=True,
        )
        mapping: Dict[int, str] = {}
        if status != 200 or not isinstance(body, dict):
            logger.info(
                "SentinelOne activities/types failed (HTTP %s): %s",
                status,
                detail or "unknown",
            )
            self._activity_types_cache = mapping
            return mapping

        items = self._list_items_from_body(body, "types", "activityTypes")
        # Some consoles return data as a bare list of {id, action}.
        if not items and isinstance(body.get("data"), list):
            items = [row for row in body["data"] if isinstance(row, dict)]

        for row in items:
            raw_id = row.get("id") if "id" in row else row.get("activityType")
            name = (
                row.get("action")
                or row.get("name")
                or row.get("activityName")
                or row.get("description")
                or ""
            )
            try:
                type_id = int(raw_id)
            except (TypeError, ValueError):
                continue
            text = str(name).strip()
            if text:
                mapping[type_id] = text

        self._activity_types_cache = mapping
        return mapping

    def iter_activities(
        self,
        *,
        created_at_gte: datetime,
        created_at_lte: Optional[datetime] = None,
        limit: int = _ACTIVITIES_PAGE_LIMIT,
    ):
        """
        Yield activity dicts from GET /activities with a required createdAt__gte.

        Every request includes ``createdAt__gte`` (unfiltered calls can time out).
        Cursor paging uses ``limit`` ≤ 1000 + ``nextCursor``. Read-only.
        """
        if created_at_gte is None:
            raise ValueError("created_at_gte is required for SentinelOne activities")

        page_limit = max(1, min(int(limit or _ACTIVITIES_PAGE_LIMIT), _ACTIVITIES_PAGE_LIMIT))
        cursor: Optional[str] = None
        gte = self.format_created_at_gte(created_at_gte)
        lte = self.format_created_at_lte(created_at_lte) if created_at_lte else None

        while True:
            params: Dict[str, Any] = {
                "limit": page_limit,
                "createdAt__gte": gte,
            }
            if lte:
                params["createdAt__lte"] = lte
            if cursor:
                params["cursor"] = cursor
            status, body, detail = self.request(
                "GET",
                f"{_API_PREFIX}/activities",
                params=params,
                include_site=True,
            )
            if status != 200 or not isinstance(body, dict):
                msg = detail or f"HTTP {status}"
                self.last_error = f"Could not list SentinelOne activities ({msg})."
                raise RuntimeError(self.last_error)

            activities = self._list_items_from_body(body, "activities")
            for activity in activities:
                yield activity

            next_cursor = self._next_cursor_from_body(body)
            if not next_cursor:
                break
            if len(activities) < page_limit:
                break
            cursor = next_cursor

    @staticmethod
    def format_created_at_lte(value: datetime) -> str:
        """Format an aware datetime for SentinelOne ``createdAt__lte`` query params."""
        return SentinelOneConnector.format_created_at_gte(value)

    def list_all_activities(
        self,
        *,
        created_at_gte: datetime,
        created_at_lte: Optional[datetime] = None,
        limit: int = _ACTIVITIES_PAGE_LIMIT,
    ) -> List[Dict[str, Any]]:
        """Materialize activities for the bound site within the time window."""
        return list(
            self.iter_activities(
                created_at_gte=created_at_gte,
                created_at_lte=created_at_lte,
                limit=limit,
            )
        )

    # ----------------------------------------------------------- threat file fetch

    def request_content(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        include_site: bool = False,
        timeout: int = 120,
    ) -> Tuple[int, Optional[bytes], Optional[str]]:
        """
        Origin-pinned request returning raw response bytes (for zip downloads).

        Never logs Authorization headers or bodies that may contain secrets.
        """
        method_u = method.upper()
        if path.startswith("http://") or path.startswith("https://"):
            url = self._url(path)
        elif (
            path.startswith(_API_PREFIX) or path.startswith("/web/") or path.startswith("/agents/")
        ):
            url = self._url(path)
        else:
            url = self._url(f"{_API_PREFIX}/{path.lstrip('/')}")

        req_params = self._site_params(params) if include_site else dict(params or {})
        last_status = 0
        content: Optional[bytes] = None

        for attempt in range(1, _MAX_TRIES + 1):
            try:
                response = self.session.request(
                    method_u,
                    url,
                    params=req_params or None,
                    timeout=timeout,
                )
            except requests.exceptions.RequestException as exc:
                self.last_error = "SentinelOne download request failed."
                self.last_status_code = 0
                logger.warning(
                    "SentinelOne %s %s content failed (attempt %s): %s",
                    method_u,
                    urlparse(url).path,
                    attempt,
                    type(exc).__name__,
                )
                return 0, None, self.last_error

            last_status = response.status_code
            self.last_status_code = last_status
            if last_status in (429, 503) and attempt < _MAX_TRIES:
                retry_after = response.headers.get("Retry-After")
                delay = 2.0 ** (attempt - 1)
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        pass
                delay = min(max(delay, 0.1), _BACKOFF_CAP_SECONDS)
                time.sleep(delay)
                continue

            detail = None
            if last_status >= 400:
                try:
                    body = strip_registration_tokens(response.json())
                except ValueError:
                    body = None
                detail = self._extract_detail(body, response)
                logger.info(
                    "SentinelOne %s %s HTTP %s",
                    method_u,
                    urlparse(url).path,
                    last_status,
                )
                return last_status, None, detail
            # Success path still buffers into memory (legacy callers). Prefer
            # download_threat_file_archive for size-capped streaming.
            content = response.content
            return last_status, content, None

        self.last_error = f"SentinelOne download exhausted retries (HTTP {last_status})."
        return last_status, content, self.last_error

    def fetch_threat_file(self, threat_id: str, *, password: str) -> Dict[str, Any]:
        """
        POST /threats/fetch-file — ask the agent to upload the threat file.

        ``password`` protects the vendor zip; callers must never log or return it.
        """
        tid = str(threat_id or "").strip()
        if not tid:
            return {"ok": False, "error": "threat_id is required."}
        if not password:
            return {"ok": False, "error": "Archive password is required."}

        status, body, detail = self.request(
            "POST",
            f"{_API_PREFIX}/threats/fetch-file",
            json_body={
                "data": {"password": password},
                "filter": {"ids": [tid]},
            },
            include_site=True,
            # Password lives in the body — never log it.
            log_body=False,
        )
        if status not in (200, 201):
            return {
                "ok": False,
                "error": detail or f"Fetch threat file failed (HTTP {status}).",
                "status": status,
            }
        data = body.get("data") if isinstance(body, dict) else None
        affected = 0
        if isinstance(data, dict):
            try:
                affected = int(data.get("affected") or 0)
            except (TypeError, ValueError):
                affected = 0
        return {"ok": True, "affected": affected, "data": data if isinstance(data, dict) else {}}

    def get_threat_timeline(
        self,
        threat_id: str,
        *,
        limit: int = 30,
    ) -> Dict[str, Any]:
        """GET /threats/{id}/timeline — used to discover fetch-file downloadUrl."""
        tid = str(threat_id or "").strip()
        if not tid:
            return {"ok": False, "error": "threat_id is required.", "events": []}
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/threats/{tid}/timeline",
            params={"skip": 0, "limit": max(1, min(int(limit), 100)), "sortOrder": "desc"},
            include_site=True,
        )
        if status != 200 or not isinstance(body, dict):
            return {
                "ok": False,
                "error": detail or f"Threat timeline failed (HTTP {status}).",
                "events": [],
            }
        events = body.get("data") if isinstance(body.get("data"), list) else []
        return {"ok": True, "events": [e for e in events if isinstance(e, dict)]}

    @staticmethod
    def extract_threat_file_download_url(timeline_events: List[Dict[str, Any]]) -> Optional[str]:
        """
        Return the first agent download path from threat timeline events.

        SentinelOne puts a relative ``downloadUrl`` (often under ``/agents/…``)
        on fetch-file activity data. Prefer ``/agents/`` paths; fall back to any
        non-empty downloadUrl on the same console.
        """
        agent_urls: List[str] = []
        other_urls: List[str] = []
        for event in timeline_events or []:
            data = event.get("data") if isinstance(event.get("data"), dict) else {}
            url = data.get("downloadUrl") or data.get("download_url")
            if not isinstance(url, str):
                continue
            text = url.strip()
            if not text:
                continue
            if text.startswith("/agents/") or "/agents/" in text:
                agent_urls.append(text)
            else:
                other_urls.append(text)
        if agent_urls:
            return agent_urls[0]
        if other_urls:
            return other_urls[0]
        return None

    def _normalize_download_path(self, download_url: str) -> Tuple[Optional[str], Optional[str]]:
        """Return (same-origin path, error). Never follows off-origin URLs."""
        path = (download_url or "").strip()
        if not path:
            return None, "download_url is required."
        if path.startswith("http://") or path.startswith("https://"):
            parsed = urlparse(path)
            origin = urlparse(self.base_url)
            if parsed.scheme != origin.scheme or parsed.netloc.lower() != origin.netloc.lower():
                return None, "Download URL must stay on the console origin."
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if ".." in path:
            return None, "Download URL path is invalid."
        return path, None

    def download_threat_file_archive(
        self,
        download_url: str,
        *,
        dest_path: Optional[str] = None,
        max_bytes: int = MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES,
    ) -> Dict[str, Any]:
        """
        Stream a same-origin threat zip to ``dest_path`` with a hard size cap.

        Never loads the full body into memory. Callers must pass ``dest_path``.
        """
        path, err = self._normalize_download_path(download_url)
        if err:
            return {"ok": False, "error": err}
        if not dest_path:
            return {"ok": False, "error": "dest_path is required for streaming download."}
        cap = int(max_bytes) if max_bytes else MAX_THREAT_ARCHIVE_DOWNLOAD_BYTES
        if cap <= 0:
            return {"ok": False, "error": "Download size cap is invalid."}

        url = self._url(path)
        try:
            response = self.session.request("GET", url, timeout=120, stream=True)
        except requests.exceptions.RequestException as exc:
            logger.warning(
                "SentinelOne GET %s stream failed: %s",
                urlparse(url).path,
                type(exc).__name__,
            )
            return {"ok": False, "error": "SentinelOne download request failed."}

        status = response.status_code
        self.last_status_code = status
        if status != 200:
            detail = None
            try:
                body = strip_registration_tokens(response.json())
                detail = self._extract_detail(body, response)
            except ValueError:
                detail = None
            logger.info("SentinelOne GET %s HTTP %s", urlparse(url).path, status)
            return {
                "ok": False,
                "error": detail or f"Threat file download failed (HTTP {status}).",
            }

        declared = response.headers.get("Content-Length")
        if declared:
            try:
                if int(declared) > cap:
                    response.close()
                    return {
                        "ok": False,
                        "error": "Threat archive exceeds the maximum allowed download size.",
                        "error_code": "download_too_large",
                    }
            except (TypeError, ValueError):
                pass

        written = 0
        try:
            with open(dest_path, "wb") as handle:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    written += len(chunk)
                    if written > cap:
                        handle.truncate(0)
                        return {
                            "ok": False,
                            "error": "Threat archive exceeds the maximum allowed download size.",
                            "error_code": "download_too_large",
                        }
                    handle.write(chunk)
        finally:
            response.close()

        if written == 0:
            return {"ok": False, "error": "Downloaded threat archive is empty."}
        return {"ok": True, "path": dest_path, "size_bytes": written}

    def get_threat(self, threat_id: str) -> Dict[str, Any]:
        """GET /threats?ids= — single threat for path/agent metadata."""
        tid = str(threat_id or "").strip()
        if not tid:
            return {"ok": False, "error": "threat_id is required."}
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/threats",
            params={"ids": tid, "limit": 1},
            include_site=True,
        )
        if status != 200 or not isinstance(body, dict):
            return {"ok": False, "error": detail or f"Threat lookup failed (HTTP {status})."}
        items = self._list_items_from_body(body, "threats")
        if not items:
            return {"ok": False, "error": "Threat not found."}
        return {"ok": True, "threat": items[0]}

    # -------------------------------------------------------- endpoint file fetch

    def submit_agent_fetch_files(
        self,
        agent_id: str,
        paths: List[str],
        *,
        password: str,
    ) -> Dict[str, Any]:
        """
        POST /agents/{id}/actions/fetch-files — queue a password-protected zip fetch.

        ``password`` must never be logged or persisted in plaintext.
        """
        aid = str(agent_id or "").strip()
        if not aid:
            return {"ok": False, "error": "agent_id is required."}
        cleaned = [str(p).strip() for p in paths if str(p).strip()]
        if not cleaned:
            return {"ok": False, "error": "At least one file path is required."}
        if len(cleaned) > 10:
            return {
                "ok": False,
                "error": "SentinelOne File Fetch allows at most 10 paths per command.",
            }
        if not password:
            return {"ok": False, "error": "Archive password is required."}

        status, body, detail = self.request(
            "POST",
            f"{_API_PREFIX}/agents/{aid}/actions/fetch-files",
            json_body={"data": {"password": password, "files": cleaned}},
            include_site=True,
            log_body=False,
        )
        if status not in (200, 201):
            err = detail or f"File Fetch submit failed (HTTP {status})."
            error_code = ""
            lowered = (detail or "").lower()
            if status == 400 and ("size" in lowered or "10 mb" in lowered or "10mb" in lowered):
                error_code = "size"
            return {
                "ok": False,
                "error": err,
                "status": status,
                "error_code": error_code,
            }
        data = body.get("data") if isinstance(body, dict) else None
        batch_uuid = None
        if isinstance(data, dict):
            batch_uuid = (
                data.get("commandBatchUuid")
                or data.get("command_batch_uuid")
                or data.get("batchUuid")
            )
        return {
            "ok": True,
            "data": data if isinstance(data, dict) else {},
            "command_batch_uuid": str(batch_uuid or "").strip() or None,
        }

    @staticmethod
    def extract_fetch_file_download_url(
        activities: List[Dict[str, Any]],
        *,
        command_batch_uuid: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> Optional[str]:
        """Return downloadUrl for a completed endpoint File Fetch command."""
        batch = (command_batch_uuid or "").strip().lower()
        aid = (agent_id or "").strip()
        for activity in activities or []:
            if not isinstance(activity, dict):
                continue
            if aid:
                act_agent = str(activity.get("agentId") or "").strip()
                if act_agent and act_agent != aid:
                    continue
            data = activity.get("data") if isinstance(activity.get("data"), dict) else {}
            act_batch = str(
                data.get("commandBatchUuid")
                or data.get("command_batch_uuid")
                or activity.get("commandBatchUuid")
                or ""
            ).strip()
            if batch and act_batch and act_batch.lower() != batch:
                continue
            activity_type = activity.get("activityType")
            try:
                type_int = int(activity_type) if activity_type is not None else None
            except (TypeError, ValueError):
                type_int = None
            url = data.get("downloadUrl") or data.get("download_url")
            if not isinstance(url, str) or not url.strip():
                continue
            text = url.strip()
            if type_int is not None and type_int not in _ACTIVITY_FETCH_READY_TYPES:
                # Still accept when downloadUrl is present; types are hints only.
                pass
            return text
        return None

    def poll_fetch_file_download_url(
        self,
        *,
        agent_id: str,
        command_batch_uuid: Optional[str] = None,
        created_at_gte: datetime,
        limit: int = 100,
    ) -> Dict[str, Any]:
        """Scan recent activities for a File Fetch download URL."""
        gte = self.format_created_at_gte(created_at_gte)
        params: Dict[str, Any] = {
            "limit": max(1, min(int(limit or 100), _ACTIVITIES_PAGE_LIMIT)),
            "createdAt__gte": gte,
        }
        if self.site_id:
            params.setdefault("siteIds", self.site_id)
        status, body, detail = self.request(
            "GET",
            f"{_API_PREFIX}/activities",
            params=params,
            include_site=True,
        )
        if status != 200 or not isinstance(body, dict):
            return {
                "ok": False,
                "error": detail or f"Activities poll failed (HTTP {status}).",
                "activities": [],
            }
        matches = self._list_items_from_body(body, "activities")
        url = self.extract_fetch_file_download_url(
            matches,
            command_batch_uuid=command_batch_uuid,
            agent_id=agent_id,
        )
        if url:
            return {"ok": True, "download_url": url}
        return {
            "ok": False,
            "error": "File Fetch download is not ready yet.",
            "activities": matches,
        }

    def download_endpoint_fetch_archive(
        self,
        download_url: str,
        *,
        dest_path: str,
        max_bytes: int = MAX_ENDPOINT_FETCH_ARCHIVE_DOWNLOAD_BYTES,
    ) -> Dict[str, Any]:
        """Stream a same-origin endpoint File Fetch zip to disk."""
        return self.download_threat_file_archive(
            download_url,
            dest_path=dest_path,
            max_bytes=max_bytes,
        )
