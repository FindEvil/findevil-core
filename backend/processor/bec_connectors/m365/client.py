"""Thin Graph / Management API client with injectable transport for tests."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlencode

import requests

from .auth import default_http_post, graph_token, management_api_token
from .regions import graph_base_url, management_api_base_url

HttpGet = Callable[..., dict[str, Any]]
HttpPost = Callable[..., dict[str, Any]]


class M365HttpTransport:
    def __init__(self, session: Optional[requests.Session] = None):
        self._session = session or requests.Session()

    def post_form(self, url: str, *, data: dict, timeout: int = 60) -> dict:
        return default_http_post(url, data=data, timeout=timeout)

    def get_json(
        self,
        url: str,
        *,
        headers: dict,
        params: Optional[dict] = None,
        timeout: int = 120,
    ) -> dict:
        r = self._session.get(url, headers=headers, params=params, timeout=timeout)
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        if r.status_code >= 400:
            err = body.get("error") if isinstance(body, dict) else r.text
            if isinstance(err, dict):
                err = err.get("message") or str(err)
            raise ValueError(str(err or r.text))
        return body if isinstance(body, dict) else {"value": body}

    def post_json(
        self,
        url: str,
        *,
        headers: dict,
        json_body: dict,
        timeout: int = 120,
    ) -> dict:
        r = self._session.post(url, headers=headers, json=json_body, timeout=timeout)
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        if r.status_code >= 400:
            err = body.get("error") if isinstance(body, dict) else r.text
            if isinstance(err, dict):
                err = err.get("message") or str(err)
            raise ValueError(str(err or r.text))
        return body if isinstance(body, dict) else {}

    def get_text(
        self,
        url: str,
        *,
        headers: Optional[dict] = None,
        timeout: int = 300,
    ) -> str:
        r = self._session.get(url, headers=headers or {}, timeout=timeout)
        if r.status_code >= 400:
            raise ValueError(r.text[:500] or f"HTTP {r.status_code}")
        return r.text

    def get_json_or_list(
        self,
        url: str,
        *,
        headers: dict,
        params: Optional[dict] = None,
        timeout: int = 120,
    ) -> dict | list:
        r = self._session.get(url, headers=headers, params=params, timeout=timeout)
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        if r.status_code >= 400:
            err = body.get("error") if isinstance(body, dict) else r.text
            if isinstance(err, dict):
                err = err.get("message") or str(err)
            raise ValueError(str(err or r.text))
        return body


class M365BecClient:
    def __init__(
        self,
        *,
        tenant_id: str,
        cloud: str,
        transport: Optional[M365HttpTransport] = None,
        custom_login_url: str = "",
        custom_graph_url: str = "",
        custom_manage_url: str = "",
    ):
        self.tenant_id = tenant_id
        self.cloud = cloud
        self.transport = transport or M365HttpTransport()
        self.custom_login_url = custom_login_url
        self.custom_graph_url = custom_graph_url
        self.custom_manage_url = custom_manage_url
        self._graph_token: Optional[str] = None
        self._manage_token: Optional[str] = None

    def _ensure_graph_token(self) -> str:
        if not self._graph_token:
            self._graph_token = graph_token(
                self.tenant_id,
                cloud=self.cloud,
                http_post=self.transport.post_form,
                custom_login_url=self.custom_login_url,
            )
        return self._graph_token

    def _ensure_manage_token(self) -> str:
        if not self._manage_token:
            self._manage_token = management_api_token(
                self.tenant_id,
                cloud=self.cloud,
                http_post=self.transport.post_form,
                custom_login_url=self.custom_login_url,
            )
        return self._manage_token

    def _graph(self, method: str, path: str, **kwargs) -> dict:
        base = graph_base_url(self.cloud, custom_graph_url=self.custom_graph_url)
        url = f"{base.rstrip('/')}/v1.0{path}" if path.startswith("/") else f"{base}/v1.0/{path}"
        headers = {"Authorization": f"Bearer {self._ensure_graph_token()}"}
        if method == "GET":
            return self.transport.get_json(url, headers=headers, params=kwargs.get("params"))
        return self.transport.post_json(url, headers=headers, json_body=kwargs.get("json") or {})

    def _graph_follow_next(self, first_page: dict) -> Iterator[dict]:
        data = first_page
        while True:
            for row in data.get("value") or []:
                if isinstance(row, dict):
                    yield row
            next_link = data.get("@odata.nextLink")
            if not next_link:
                break
            headers = {"Authorization": f"Bearer {self._ensure_graph_token()}"}
            data = self.transport.get_json(next_link, headers=headers)

    def graph_list_all(self, path: str, *, params: Optional[dict] = None) -> list[dict]:
        return list(self._graph_follow_next(self._graph("GET", path, params=params or {})))

    def list_users_page(self, *, top: int = 1, params: Optional[dict] = None) -> dict:
        q = dict(params or {})
        q.setdefault("$top", top)
        return self._graph("GET", "/users", params=q)

    def list_sign_ins(self, *, top: int = 1) -> dict:
        return self._graph("GET", "/auditLogs/signIns", params={"$top": top})

    def list_directory_audits(self, *, top: int = 1) -> dict:
        return self._graph("GET", "/auditLogs/directoryAudits", params={"$top": top})

    def list_oauth2_permission_grants(self, *, top: int = 1) -> dict:
        return self._graph("GET", "/oauth2PermissionGrants", params={"$top": top})

    def list_message_traces(self, *, params: dict) -> dict:
        return self._graph("GET", "/admin/exchange/tracing/messageTraces", params=params)

    def iter_message_traces(
        self, *, start: datetime, end: datetime, page_size: int = 500
    ) -> Iterator[dict]:
        """Message trace allows at most 10 days per query; page with @odata.nextLink."""
        window = timedelta(days=10)
        cur = start
        while cur < end:
            chunk_end = min(cur + window, end)
            params = {
                "$top": page_size,
                "startDate": cur.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "endDate": chunk_end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            }
            yield from self._graph_follow_next(self.list_message_traces(params=params))
            cur = chunk_end

    def get_user_mailbox_settings(self, user_id: str) -> dict:
        return self._graph("GET", f"/users/{user_id}/mailboxSettings")

    def list_inbox_rules(self, user_id: str) -> dict:
        return self._graph("GET", f"/users/{user_id}/mailFolders/inbox/messageRules")

    def start_audit_log_query(self, payload: dict) -> dict:
        return self._graph("POST", "/security/auditLog/queries", json=payload)

    def get_audit_log_query(self, query_id: str) -> dict:
        return self._graph("GET", f"/security/auditLog/queries/{query_id}")

    def list_audit_log_query_records_page(self, query_id: str, *, top: int = 999) -> dict:
        return self._graph(
            "GET",
            f"/security/auditLog/queries/{query_id}/records",
            params={"$top": top},
        )

    def fetch_audit_log_query_records(
        self,
        payload: dict,
        *,
        poll_interval_sec: float = 3.0,
        max_polls: int = 100,
    ) -> list[dict]:
        """Create async Purview audit query, poll to completion, return all record pages."""
        created = self.start_audit_log_query(payload)
        query_id = str(created.get("id") or "")
        if not query_id:
            raise ValueError("auditLog query missing id")
        status = str(created.get("status") or "").lower()
        polls = 0
        while status not in ("succeeded", "completed", "success") and polls < max_polls:
            if status == "failed":
                raise ValueError("auditLog query failed")
            if poll_interval_sec > 0:
                time.sleep(poll_interval_sec)
            row = self.get_audit_log_query(query_id)
            status = str(row.get("status") or "").lower()
            polls += 1
        if status not in ("succeeded", "completed", "success"):
            raise ValueError(f"auditLog query not ready: {status or 'unknown'}")
        records: list[dict] = []
        page = self.list_audit_log_query_records_page(query_id)
        while True:
            for item in page.get("value") or []:
                if isinstance(item, dict):
                    records.append(item)
            next_link = page.get("@odata.nextLink")
            if not next_link:
                break
            headers = {"Authorization": f"Bearer {self._ensure_graph_token()}"}
            page = self.transport.get_json(next_link, headers=headers)
        return records

    def management_list_content(
        self,
        *,
        content_type: str,
        start_time: str,
        end_time: str,
    ) -> dict:
        base = management_api_base_url(self.cloud, custom_manage_url=self.custom_manage_url)
        qs = urlencode(
            {
                "contentType": content_type,
                "startTime": start_time,
                "endTime": end_time,
            }
        )
        url = f"{base}/api/v1.0/{self.tenant_id}/activity/feed/subscriptions/content?{qs}"
        headers = {"Authorization": f"Bearer {self._ensure_manage_token()}"}
        body = self.transport.get_json_or_list(url, headers=headers)
        if isinstance(body, list):
            return body
        if isinstance(body, dict):
            value = body.get("value")
            if isinstance(value, list):
                return value
        return []

    @staticmethod
    def parse_management_jsonl(text: str) -> list[dict]:
        records: list[dict] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            records.append(json.loads(line))
        return records

    def management_download_audit_records(
        self,
        *,
        content_type: str,
        start_time: str,
        end_time: str,
    ) -> list[dict]:
        """List content blobs and download JSONL audit events from each contentUri."""
        listing = self.management_list_content(
            content_type=content_type,
            start_time=start_time,
            end_time=end_time,
        )
        blobs = listing if isinstance(listing, list) else []
        headers = {"Authorization": f"Bearer {self._ensure_manage_token()}"}
        records: list[dict] = []
        for item in blobs:
            if not isinstance(item, dict):
                continue
            uri = item.get("contentUri") or item.get("contentURL")
            if not uri:
                continue
            text = self.transport.get_text(str(uri), headers=headers)
            records.extend(self.parse_management_jsonl(text))
        return records

    def list_service_principals(self, *, top: int = 999) -> dict:
        return self._graph("GET", "/servicePrincipals", params={"$top": top})

    def list_app_role_assignments(self, service_principal_id: str) -> dict:
        return self._graph(
            "GET",
            f"/servicePrincipals/{service_principal_id}/appRoleAssignedTo",
        )

    def list_directory_roles(self) -> dict:
        return self._graph("GET", "/directoryRoles", params={"$expand": "members"})

    def list_devices_page(self, *, top: int = 999) -> dict:
        return self._graph("GET", "/devices", params={"$top": top})

    def list_user_authentication_methods(self, user_id: str) -> dict:
        return self._graph("GET", f"/users/{user_id}/authentication/methods")
