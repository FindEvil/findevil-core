#!/usr/bin/env python3
"""
CrowdStrike Falcon EDR Connector

Connects to CrowdStrike Falcon API v2 to enrich system information.
"""

import logging
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..falcon_regions import (
    FALCON_REGION_CUSTOM,
    FALCON_REGION_URLS,
    canonical_url_for_region,
    normalize_falcon_base_url,
    region_code_from_base_url,
    region_from_cs_header,
)
from .base import EDRConnectorBase
from .crowdstrike_rtr import CrowdStrikeRTRMixin
from .edr_ip_facts import falcon_network_facts

logger = logging.getLogger(__name__)

# Falcon query API default page size (stay under documented limits).
_DEVICE_QUERY_LIMIT = 500
_DEVICE_ENTITY_CHUNK = 100
_OAUTH_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _entity_ids_query_params(ids: List[str]) -> List[Tuple[str, str]]:
    """
    Falcon GET /devices/entities/devices/v1 expects repeated `ids` query keys
    (OpenAPI collectionFormat: multi), not a single comma-separated value.
    """
    return [("ids", i) for i in ids if i]


def _escape_fql_string(value: str) -> str:
    """Escape single quotes for Falcon Query Language string literals."""
    return (value or "").replace("\\", "\\\\").replace("'", "\\'")


class CrowdStrikeConnector(CrowdStrikeRTRMixin, EDRConnectorBase):
    """CrowdStrike Falcon API connector."""

    def __init__(self, base_url: str, credentials: Dict[str, str]):
        """
        Initialize CrowdStrike connector.

        Args:
            base_url: CrowdStrike API base URL (e.g., https://api.crowdstrike.com)
            credentials: Dictionary containing 'client_id' and 'client_secret'
        """
        super().__init__(base_url, credentials)
        self.access_token = None
        self.last_auth_error: Optional[str] = None
        self.detected_region: Optional[str] = region_code_from_base_url(self.base_url)
        self.region_switched = False

    def _apply_detected_region(self, region: str) -> bool:
        """
        Switch connector base_url to a named Falcon cloud when the region differs.

        Returns True when base_url changed.
        """
        if region == FALCON_REGION_CUSTOM or region not in FALCON_REGION_URLS:
            return False
        new_url = normalize_falcon_base_url(canonical_url_for_region(region) or "")
        if not new_url or new_url == normalize_falcon_base_url(self.base_url):
            self.detected_region = region
            return False
        logger.info(
            "CrowdStrike OAuth redirected to region %s; switching base URL from %s to %s",
            region,
            self.base_url,
            new_url,
        )
        self.base_url = new_url
        self.detected_region = region
        self.region_switched = True
        return True

    def _oauth_error_detail(self, response) -> str:
        extra = ""
        try:
            payload = response.json()
            err_list = payload.get("errors") or []
            if err_list:
                first = err_list[0]
                if isinstance(first, dict):
                    bit = first.get("message") or first.get("code") or ""
                    if bit:
                        extra = f" ({bit})"
                elif isinstance(first, str) and first:
                    extra = f" ({first})"
            elif isinstance(payload.get("error_description"), str):
                extra = f" ({payload['error_description'][:300]})"
            elif isinstance(payload.get("error"), str):
                extra = f" ({payload['error']})"
        except Exception:
            pass
        return f"OAuth HTTP {response.status_code}{extra}".strip()

    def authenticate(self) -> bool:
        """
        Authenticate with CrowdStrike Falcon API using OAuth2.

        Follows CrowdStrike cloud redirects (3xx + X-Cs-Region) once so a wrong
        starting region can auto-correct to the tenant's Falcon cloud.

        Returns:
            True if authentication successful, False otherwise
        """
        self.last_auth_error = None
        self.region_switched = False
        self.detected_region = region_code_from_base_url(self.base_url)
        try:
            auth_data = {
                "client_id": self.credentials.get("client_id"),
                "client_secret": self.credentials.get("client_secret"),
            }

            for attempt in range(2):
                auth_url = f"{self.base_url}/oauth2/token"
                response = self.session.post(
                    auth_url,
                    data=auth_data,
                    timeout=60,
                    allow_redirects=False,
                )

                if response.status_code in _OAUTH_REDIRECT_STATUSES:
                    region = region_from_cs_header(response.headers.get("X-Cs-Region"))
                    if not region:
                        self.last_auth_error = (
                            "Falcon redirected OAuth to another cloud but did not "
                            "include X-Cs-Region. Select the correct region manually."
                        )
                        logger.error("CrowdStrike OAuth redirect without X-Cs-Region")
                        return False
                    if not self._apply_detected_region(region):
                        self.last_auth_error = (
                            f"Falcon redirected OAuth to region {region}, which could "
                            "not be mapped to a known API base URL."
                        )
                        return False
                    if attempt == 0:
                        continue
                    self.last_auth_error = (
                        "Falcon kept redirecting OAuth after switching cloud regions."
                    )
                    return False

                if not response.ok:
                    # Some clouds return an error body while still advertising the
                    # correct region via X-Cs-Region — switch and retry once.
                    region = region_from_cs_header(response.headers.get("X-Cs-Region"))
                    if attempt == 0 and region and self._apply_detected_region(region):
                        continue
                    self.last_auth_error = self._oauth_error_detail(response)
                    logger.error("CrowdStrike OAuth failed: %s", self.last_auth_error)
                    return False

                auth_result = response.json()
                self.access_token = auth_result.get("access_token")

                if self.access_token:
                    # Successful token responses also include X-Cs-Region for the
                    # cloud that issued the token; keep connector URL aligned.
                    region = region_from_cs_header(response.headers.get("X-Cs-Region"))
                    if region and region in FALCON_REGION_URLS:
                        if normalize_falcon_base_url(
                            canonical_url_for_region(region) or ""
                        ) != normalize_falcon_base_url(self.base_url):
                            # Token is for a different cloud than our base URL —
                            # switch and re-auth so subsequent Hosts calls hit the
                            # correct origin.
                            if attempt == 0 and self._apply_detected_region(region):
                                self.access_token = None
                                self.authenticated = False
                                continue
                        else:
                            self.detected_region = region
                    self.session.headers.update({"Authorization": f"Bearer {self.access_token}"})
                    self.authenticated = True
                    logger.info(
                        "Successfully authenticated with CrowdStrike Falcon API (%s)",
                        self.detected_region or "unknown",
                    )
                    return True
                self.last_auth_error = "No access_token in OAuth response."
                logger.error("No access token received from CrowdStrike API")
                return False

            self.last_auth_error = "CrowdStrike OAuth failed after region redirect."
            return False

        except Exception as e:
            self.last_auth_error = str(e) or type(e).__name__
            logger.error("CrowdStrike authentication failed: %s", e)
            return False

    def verify_hosts_read_access(self) -> Tuple[bool, Optional[str]]:
        """
        Confirm the API client can call device query (requires Hosts: Read scope).

        OAuth alone does not prove Hosts permissions; this performs a minimal
        GET /devices/queries/devices/v1?limit=1.

        Returns:
            (True, None) on success, or (False, user-facing error message).
        """
        if not self.authenticated and not self.authenticate():
            return (
                False,
                "Could not obtain an OAuth token from Falcon. Check client ID, "
                "client secret, and API base URL for your cloud region.",
            )
        url = f"{self.base_url}/devices/queries/devices/v1"
        try:
            response = self.session.get(url, params={"limit": 1}, timeout=60)
        except Exception as e:
            logger.error("CrowdStrike Hosts verify request failed: %s", e)
            return False, f"Could not reach Falcon Hosts API: {e}"

        if response.status_code == 200:
            return True, None

        extra = ""
        try:
            payload = response.json()
            err_list = payload.get("errors") or []
            if err_list:
                first = err_list[0]
                if isinstance(first, dict):
                    msg = first.get("message") or first.get("code") or ""
                    if msg:
                        extra = f" Falcon message: {msg}"
                else:
                    extra = f" Falcon message: {first}"
        except Exception:
            pass

        if response.status_code == 403:
            return (
                False,
                "Falcon denied access to the Hosts API (HTTP 403). "
                "On your API client, enable Hosts — Read (query and read devices). "
                "OAuth can succeed without this scope." + extra,
            )
        if response.status_code == 401:
            return (
                False,
                "Falcon rejected the token for Hosts API (HTTP 401)." + extra,
            )
        return (
            False,
            f"Hosts API check failed (HTTP {response.status_code})." + extra,
        )

    def _probe_request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        timeout: int = 30,
    ) -> Tuple[int, Optional[str]]:
        """
        Perform a lightweight Falcon API request for permission probing.

        Returns (status_code, error_message_or_none).
        """
        if not self.authenticated and not self.authenticate():
            detail = getattr(self, "last_auth_error", None) or "OAuth failed."
            return 401, detail

        url = path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"
        try:
            response = self.session.request(
                method,
                url,
                params=params,
                json=json_body,
                timeout=timeout,
            )
        except Exception as exc:
            logger.warning("CrowdStrike probe %s %s failed: %s", method, path, exc)
            return 0, str(exc)

        detail = None
        if response.status_code >= 400:
            try:
                payload = response.json()
                err_list = payload.get("errors") or []
                if err_list:
                    first = err_list[0]
                    if isinstance(first, dict):
                        detail = first.get("message") or first.get("code")
                    else:
                        detail = str(first)
            except Exception:
                detail = None
        return response.status_code, detail

    @staticmethod
    def _classify_probe_status(http_status: int) -> str:
        """Map HTTP status to granted / denied / unknown for scope probes."""
        if http_status == 0:
            return "unknown"
        if http_status in (200, 201, 204):
            return "granted"
        # Passed authz but request was invalid — scope is present.
        if http_status in (400, 404, 422):
            return "granted"
        if http_status in (401, 403):
            return "denied"
        return "unknown"

    def probe_integration_capabilities(self) -> Dict[str, Any]:
        """
        Probe Falcon API access for scopes and product capabilities.

        CrowdStrike does not expose configured OAuth scopes via API; results are
        inferred from lightweight endpoint checks.
        """
        oauth_ok = False
        if self.authenticate():
            oauth_ok = True

        permissions: List[Dict[str, Any]] = []

        def add_permission(
            scope: str,
            read_status: str,
            write_status: str,
            *,
            read_detail: Optional[str] = None,
            write_detail: Optional[str] = None,
            required_for: Optional[List[str]] = None,
        ) -> None:
            permissions.append(
                {
                    "scope": scope,
                    "read": read_status,
                    "write": write_status,
                    "read_detail": read_detail,
                    "write_detail": write_detail,
                    "required_for": required_for or [],
                }
            )

        if not oauth_ok:
            for scope, required in (
                ("hosts", ["host_inventory"]),
                ("real_time_response", ["rtr_acquire"]),
                ("alerts", ["alerts"]),
                ("incidents", ["incidents"]),
            ):
                add_permission(scope, "unknown", "unknown", required_for=required)
        else:
            hosts_read_code, hosts_read_detail = self._probe_request(
                "GET", "devices/queries/devices/v1", params={"limit": 1}
            )
            hosts_read = self._classify_probe_status(hosts_read_code)

            hosts_write_code, hosts_write_detail = self._probe_request(
                "POST",
                "devices/entities/devices-actions/v2",
                params={"action_name": "contain"},
                json_body={"ids": []},
            )
            hosts_write = self._classify_probe_status(hosts_write_code)
            add_permission(
                "hosts",
                hosts_read,
                hosts_write,
                read_detail=hosts_read_detail,
                write_detail=hosts_write_detail,
                required_for=["host_inventory"],
            )

            rtr_read_code, rtr_read_detail = self._probe_request(
                "GET",
                "real-time-response/queries/sessions/v1",
                params={"limit": 1},
            )
            rtr_read = self._classify_probe_status(rtr_read_code)

            rtr_write_code, rtr_write_detail = self._probe_request(
                "POST",
                "real-time-response/combined/batch-init-session/v1",
                json_body={"device_ids": []},
            )
            rtr_write = self._classify_probe_status(rtr_write_code)
            add_permission(
                "real_time_response",
                rtr_read,
                rtr_write,
                read_detail=rtr_read_detail,
                write_detail=rtr_write_detail,
                required_for=["rtr_acquire"],
            )

            alerts_code, alerts_detail = self._probe_request(
                "GET",
                "alerts/queries/alerts/v1",
                params={"limit": 1},
            )
            alerts_status = self._classify_probe_status(alerts_code)
            add_permission(
                "alerts",
                alerts_status,
                "unknown",
                read_detail=alerts_detail,
                required_for=["alerts"],
            )

            incidents_code, incidents_detail = self._probe_request(
                "GET",
                "incidents/queries/incidents/v1",
                params={"limit": 1},
            )
            incidents_status = self._classify_probe_status(incidents_code)
            add_permission(
                "incidents",
                incidents_status,
                "unknown",
                read_detail=incidents_detail,
                required_for=["incidents"],
            )

        def _perm(scope: str, access: str) -> bool:
            for row in permissions:
                if row["scope"] == scope:
                    return row.get(access) == "granted"
            return False

        capabilities = [
            {
                "id": "host_inventory",
                "label": "Host inventory sync",
                "available": _perm("hosts", "read"),
                "reason": None if _perm("hosts", "read") else "no_scope_or_license",
            },
            {
                "id": "rtr_acquire",
                "label": "Remote file acquisition (RTR)",
                "available": _perm("real_time_response", "read")
                and _perm("real_time_response", "write"),
                "reason": (
                    None
                    if _perm("real_time_response", "read") and _perm("real_time_response", "write")
                    else "no_scope_or_license"
                ),
            },
            {
                "id": "alerts",
                "label": "Alert ingestion",
                "available": _perm("alerts", "read"),
                "reason": None if _perm("alerts", "read") else "no_scope_or_license",
            },
            {
                "id": "incidents",
                "label": "Incident ingestion",
                "available": _perm("incidents", "read"),
                "reason": (None if _perm("incidents", "read") else "no_scope_or_license"),
            },
        ]

        return {
            "oauth_ok": oauth_ok,
            "permissions": permissions,
            "capabilities": capabilities,
            "limitations": [
                "Scope list is inferred by API probes; Falcon does not expose configured OAuth scopes.",
                "Subscription bundle (Go/Pro/Enterprise) cannot be read directly from the API.",
            ],
        }

    def iter_device_entities(self, device_filter: Optional[str] = None) -> Iterator[Dict[str, Any]]:
        """
        Paginate device IDs then yield device detail dicts from Falcon.

        Args:
            device_filter: Optional FQL filter; default lists all devices (no filter).

        Yields:
            Raw device resource dicts from /devices/entities/devices/v1.
        """
        if not self.authenticated and not self.authenticate():
            return
        offset = 0
        while True:
            params: Dict[str, Any] = {"limit": _DEVICE_QUERY_LIMIT, "offset": offset}
            if device_filter:
                params["filter"] = device_filter
            response = self._make_request("GET", "devices/queries/devices/v1", params=params)
            if not response:
                break
            body = response.json()
            raw = body.get("resources") or []
            ids: List[str] = [str(i) for i in raw if i is not None and str(i)]
            if not ids:
                break
            for chunk_start in range(0, len(ids), _DEVICE_ENTITY_CHUNK):
                chunk = ids[chunk_start : chunk_start + _DEVICE_ENTITY_CHUNK]
                id_params = _entity_ids_query_params(chunk)
                if not id_params:
                    continue
                detail_resp = self._make_request(
                    "GET",
                    "devices/entities/devices/v1",
                    params=id_params,
                )
                if not detail_resp:
                    logger.warning(
                        "CrowdStrike GetDeviceDetailsV1 failed for %s host id(s); "
                        "sync will skip this chunk.",
                        len(chunk),
                    )
                    continue
                for device in detail_resp.json().get("resources") or []:
                    yield device
            offset += len(ids)
            if len(ids) < _DEVICE_QUERY_LIMIT:
                break

    def list_all_devices(self) -> List[Dict[str, Any]]:
        """Return all device detail dicts (host inventory)."""
        return list(self.iter_device_entities())

    def get_online_states(self, device_ids: List[str]) -> Dict[str, str]:
        """
        Map Falcon device_id -> online | offline | unknown using
        GET /devices/entities/online-state/v1.

        The device entity `status` field (e.g. \"normal\") describes host record
        state, not whether the sensor is currently connected; use this for
        connectivity.
        """
        result: Dict[str, str] = {}
        if not device_ids:
            return result
        if not self.authenticated and not self.authenticate():
            return result

        for chunk_start in range(0, len(device_ids), _DEVICE_ENTITY_CHUNK):
            chunk = [d for d in device_ids[chunk_start : chunk_start + _DEVICE_ENTITY_CHUNK] if d]
            if not chunk:
                continue
            id_params = _entity_ids_query_params(chunk)
            resp = self._make_request(
                "GET",
                "devices/entities/online-state/v1",
                params=id_params,
            )
            if not resp:
                logger.warning(
                    "CrowdStrike GetOnlineState_V1 failed for %s host id(s).",
                    len(chunk),
                )
                continue
            try:
                body = resp.json()
                for row in body.get("resources") or []:
                    if not isinstance(row, dict):
                        continue
                    did = str(row.get("id") or row.get("device_id") or "").strip()
                    raw = (row.get("state") or "unknown").strip().lower()
                    if did and raw in ("online", "offline", "unknown"):
                        result[did] = raw
                    elif did:
                        result[did] = "unknown"
            except Exception as e:
                logger.warning("Could not parse online-state response: %s", e)
        return result

    def device_to_standard_info(self, device: Dict[str, Any]) -> Dict[str, Any]:
        """Map a Falcon device entity to the shared EDR system_info shape."""
        facts = falcon_network_facts(device)
        system_info = {
            "hostname": device.get("hostname", ""),
            "os_version": device.get("os_version", ""),
            "os_display_name": device.get("os_product_name", ""),
            "ip_addresses": facts["ip_addresses"],
            "domain": device.get("domain", ""),
            "system_id": device.get("device_id", ""),
            "last_seen": device.get("last_seen", ""),
            "status": device.get("status", ""),
        }
        standardized = self._standardize_system_info(system_info)
        standardized["network_interfaces"] = facts["network_interfaces"]
        standardized["ip_roles"] = facts["ip_roles"]
        return standardized

    def get_system_info(self, system_identifier: str) -> Dict[str, Any]:
        """
        Fetch system information from CrowdStrike Falcon API.

        Args:
            system_identifier: Hostname, IP, or device ID

        Returns:
            Dictionary containing system information
        """
        try:
            safe = _escape_fql_string(system_identifier)
            # FQL: ',' = OR, '+' = AND between properties
            device_filter = f"(hostname:['{safe}']),(local_ip:['{safe}'])"

            devices: List[Dict[str, Any]] = []
            for device in self.iter_device_entities(device_filter=device_filter):
                devices.append(device)
                break

            if not devices:
                # Try matching device_id directly (AID)
                if re.fullmatch(r"[a-f0-9]{32}", system_identifier.lower()):
                    detail_resp = self._make_request(
                        "GET",
                        "devices/entities/devices/v1",
                        params=[("ids", system_identifier)],
                    )
                    if detail_resp:
                        res = detail_resp.json().get("resources") or []
                        if res:
                            devices.append(res[0])

            if not devices:
                logger.warning("No devices found for identifier: %s", system_identifier)
                return {}

            return self.device_to_standard_info(devices[0])

        except Exception as e:
            logger.error(
                "Error fetching CrowdStrike system info for %s: %s",
                system_identifier,
                e,
            )
            return {}

    def _extract_ip_addresses(self, device: Dict[str, Any]) -> List[str]:
        """Flatten Falcon IP fields, including list-valued adapter addresses."""
        return falcon_network_facts(device)["ip_addresses"]
