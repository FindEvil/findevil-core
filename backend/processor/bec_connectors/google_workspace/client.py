"""Google Admin Reports, Gmail settings, and Directory API client."""

from __future__ import annotations

from typing import Iterator, Optional

import requests

from .auth import build_delegated_assertion, default_google_token_post, exchange_jwt_for_token
from .scopes import GOOGLE_BEC_SCOPES


class GoogleBecClient:
    def __init__(
        self,
        *,
        impersonate_admin: str,
        transport: Optional[requests.Session] = None,
    ):
        self.impersonate_admin = impersonate_admin
        self.transport = transport or requests.Session()
        self._token: Optional[str] = None

    def _ensure_token(self) -> str:
        if not self._token:
            assertion = build_delegated_assertion(
                subject=self.impersonate_admin,
                scopes=GOOGLE_BEC_SCOPES,
            )
            self._token = exchange_jwt_for_token(
                assertion,
                http_post=lambda url, data: default_google_token_post(url, data=data),
            )
        return self._token

    def _get(self, url: str, *, params: Optional[dict] = None) -> dict:
        headers = {"Authorization": f"Bearer {self._ensure_token()}"}
        r = self.transport.get(url, headers=headers, params=params, timeout=120)
        try:
            body = r.json()
        except Exception:
            body = {"raw": r.text}
        if r.status_code >= 400:
            err = body.get("error", {}).get("message") if isinstance(body, dict) else r.text
            raise ValueError(str(err or r.text))
        return body if isinstance(body, dict) else {"items": body}

    def list_reports_activities(
        self,
        *,
        application_name: str,
        start_time: str,
        end_time: str,
        max_results: int = 10,
        page_token: str = "",
    ) -> dict:
        params: dict = {
            "startTime": start_time,
            "endTime": end_time,
            "maxResults": max_results,
        }
        if page_token:
            params["pageToken"] = page_token
        return self._get(
            "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/"
            f"{application_name}",
            params=params,
        )

    def iter_reports_activities(
        self,
        *,
        application_name: str,
        start_time: str,
        end_time: str,
        page_size: int = 500,
    ) -> Iterator[dict]:
        page_token = ""
        while True:
            page = self.list_reports_activities(
                application_name=application_name,
                start_time=start_time,
                end_time=end_time,
                max_results=page_size,
                page_token=page_token,
            )
            yield from page.get("items") or []
            page_token = str(page.get("nextPageToken") or "")
            if not page_token:
                break

    def list_users(self, *, max_results: int = 100, page_token: str = "") -> dict:
        params: dict = {"customer": "my_customer", "maxResults": max_results}
        if page_token:
            params["pageToken"] = page_token
        return self._get(
            "https://admin.googleapis.com/admin/directory/v1/users",
            params=params,
        )

    def list_all_users(self, *, page_size: int = 500) -> list[dict]:
        rows: list[dict] = []
        page_token = ""
        while True:
            page = self.list_users(max_results=page_size, page_token=page_token)
            rows.extend(page.get("users") or [])
            page_token = str(page.get("nextPageToken") or "")
            if not page_token:
                break
        return rows

    def gmail_settings_bundle(self, user_email: str) -> dict:
        base = f"https://gmail.googleapis.com/gmail/v1/users/{user_email}/settings"
        return {
            "filters": self._get(f"{base}/filters"),
            "autoForwarding": self._get(f"{base}/autoForwarding"),
            "forwardingAddresses": self._get(f"{base}/forwardingAddresses"),
            "delegates": self._get(f"{base}/delegates"),
            "sendAs": self._get(f"{base}/sendAs"),
        }

    def list_user_tokens(self, user_email: str) -> dict:
        return self._get(
            f"https://admin.googleapis.com/admin/directory/v1/users/{user_email}/tokens"
        )

    def list_alerts(self) -> dict:
        return self._get("https://alertcenter.googleapis.com/v1beta1/alerts")
