"""App-only token via certificate client assertion (multi-tenant after admin consent)."""

from __future__ import annotations

import time
import uuid
from typing import Any, Callable

import jwt
from django.conf import settings

from .regions import graph_base_url, login_base_url

TokenRequestFn = Callable[..., dict[str, Any]]


def _load_app_config(cloud: str) -> tuple[str, str, str]:
    client_id = (getattr(settings, "M365_BEC_APP_CLIENT_ID", None) or "").strip()
    pem = (getattr(settings, "M365_BEC_CERT_PRIVATE_KEY_PEM", None) or "").strip()
    thumbprint = (getattr(settings, "M365_BEC_CERT_THUMBPRINT", None) or "").strip()
    if not client_id or not pem:
        raise ValueError("M365 BEC app is not configured on this deployment")
    return client_id, pem, thumbprint


def build_client_assertion(
    *,
    client_id: str,
    tenant_id: str,
    private_key_pem: str,
    thumbprint: str,
    login_host: str,
) -> str:
    now = int(time.time())
    claims = {
        "aud": f"{login_host.rstrip('/')}/{tenant_id}/oauth2/v2.0/token",
        "iss": client_id,
        "sub": client_id,
        "jti": str(uuid.uuid4()),
        "nbf": now,
        "exp": now + 600,
    }
    headers = {"x5t#S256": thumbprint} if thumbprint else {}
    return jwt.encode(claims, private_key_pem, algorithm="RS256", headers=headers)


def request_app_token(
    *,
    tenant_id: str,
    cloud: str,
    scope: str,
    http_post: TokenRequestFn,
    custom_login_url: str = "",
) -> str:
    client_id, pem, thumbprint = _load_app_config(cloud)
    login = login_base_url(cloud, custom_login_url=custom_login_url)
    assertion = build_client_assertion(
        client_id=client_id,
        tenant_id=tenant_id,
        private_key_pem=pem,
        thumbprint=thumbprint,
        login_host=login,
    )
    token_url = f"{login}/{tenant_id}/oauth2/v2.0/token"
    data = {
        "client_id": client_id,
        "scope": scope,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": assertion,
        "grant_type": "client_credentials",
    }
    resp = http_post(token_url, data=data, timeout=60)
    access = resp.get("access_token")
    if not access:
        raise ValueError(resp.get("error_description") or resp.get("error") or "token_failed")
    return str(access)


def graph_token(
    tenant_id: str,
    *,
    cloud: str,
    http_post: TokenRequestFn,
    custom_login_url: str = "",
) -> str:
    graph_root = graph_base_url(cloud)
    return request_app_token(
        tenant_id=tenant_id,
        cloud=cloud,
        scope=f"{graph_root}/.default",
        http_post=http_post,
        custom_login_url=custom_login_url,
    )


def management_api_token(
    tenant_id: str,
    *,
    cloud: str,
    http_post: TokenRequestFn,
    custom_login_url: str = "",
) -> str:
    return request_app_token(
        tenant_id=tenant_id,
        cloud=cloud,
        scope="https://manage.office.com/.default",
        http_post=http_post,
        custom_login_url=custom_login_url,
    )


def default_http_post(url: str, *, data: dict, timeout: int) -> dict:
    import requests

    r = requests.post(url, data=data, timeout=timeout)
    try:
        body = r.json()
    except Exception:
        body = {"error": r.text}
    if r.status_code >= 400:
        err = body.get("error_description") or body.get("error") or r.text
        raise ValueError(str(err))
    return body
