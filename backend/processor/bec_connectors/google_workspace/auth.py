"""Service account JWT with domain-wide delegation."""

from __future__ import annotations

import json
import time
from typing import Any, Callable, Optional

import jwt
from django.conf import settings

TokenExchangeFn = Callable[..., str]


def _service_account_info() -> dict[str, Any]:
    raw = getattr(settings, "GOOGLE_BEC_SERVICE_ACCOUNT_JSON", None) or ""
    if isinstance(raw, dict):
        return raw
    text = str(raw).strip()
    if text:
        return json.loads(text)
    client_email = (getattr(settings, "GOOGLE_BEC_SERVICE_ACCOUNT_EMAIL", None) or "").strip()
    private_key = (
        getattr(settings, "GOOGLE_BEC_SERVICE_ACCOUNT_PRIVATE_KEY_PEM", None) or ""
    ).strip()
    if not client_email or not private_key:
        raise ValueError("Google BEC service account is not configured on this deployment")
    return {
        "client_email": client_email,
        "private_key": private_key.replace("\\n", "\n"),
        "token_uri": "https://oauth2.googleapis.com/token",
    }


def build_delegated_assertion(
    *,
    subject: str,
    scopes: tuple[str, ...],
    sa_info: Optional[dict[str, Any]] = None,
) -> str:
    info = sa_info or _service_account_info()
    now = int(time.time())
    claims = {
        "iss": info["client_email"],
        "sub": subject,
        "scope": " ".join(scopes),
        "aud": info.get("token_uri", "https://oauth2.googleapis.com/token"),
        "iat": now,
        "exp": now + 3600,
    }
    return jwt.encode(claims, info["private_key"], algorithm="RS256")


def exchange_jwt_for_token(assertion: str, *, http_post) -> str:
    info = _service_account_info()
    data = {
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion,
    }
    resp = http_post(info.get("token_uri", "https://oauth2.googleapis.com/token"), data=data)
    access = resp.get("access_token")
    if not access:
        raise ValueError(resp.get("error_description") or resp.get("error") or "token_failed")
    return str(access)


def default_google_token_post(url: str, *, data: dict) -> dict:
    import requests

    r = requests.post(url, data=data, timeout=60)
    body = r.json()
    if r.status_code >= 400:
        raise ValueError(body.get("error_description") or body.get("error") or r.text)
    return body
