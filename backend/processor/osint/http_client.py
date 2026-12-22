"""Outbound HTTP for OSINT providers (respect offline mode and rate-limit headers)."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .egress import osint_offline_mode

logger = logging.getLogger(__name__)


class OsintOfflineError(Exception):
    """Raised when OSINT_OFFLINE_MODE blocks outbound calls."""


@dataclass
class OsintHttpResponse:
    status: int
    data: dict[str, Any] | None
    body: str
    retry_after_seconds: int | None = None


def _parse_retry_after(headers: Any) -> int | None:
    raw = None
    if headers is not None:
        raw = headers.get("Retry-After") or headers.get("retry-after")
    if raw is None:
        return None
    try:
        return max(1, int(str(raw).strip()))
    except ValueError:
        return None


def osint_http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
    json_body: dict[str, Any] | None = None,
) -> OsintHttpResponse:
    if osint_offline_mode():
        raise OsintOfflineError("OSINT offline mode is enabled.")
    hdrs = {
        "Accept": "application/json",
        "User-Agent": "FindEvil-OSINT/1.0",
        **(headers or {}),
    }
    payload = body
    if payload is None and json_body is not None:
        hdrs.setdefault("Content-Type", "application/json")
        payload = json.dumps(json_body).encode("utf-8")
    req = urllib.request.Request(
        url,
        method=method,
        headers=hdrs,
        data=payload,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status = int(getattr(resp, "status", 200) or 200)
            retry_after = _parse_retry_after(getattr(resp, "headers", None))
            data = None
            if body:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict):
                        data = parsed
                except json.JSONDecodeError:
                    data = None
            return OsintHttpResponse(
                status=status, data=data, body=body, retry_after_seconds=retry_after
            )
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        data = None
        if body:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, dict):
                    data = parsed
            except json.JSONDecodeError:
                pass
        retry_after = _parse_retry_after(exc.headers)
        return OsintHttpResponse(
            status=int(exc.code),
            data=data,
            body=body,
            retry_after_seconds=retry_after,
        )
    except OsintOfflineError:
        raise
    except Exception as exc:
        logger.debug("OSINT HTTP request failed: %s", type(exc).__name__)
        raise


def osint_http_request_json(
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 20.0,
) -> OsintHttpResponse:
    """JSON-friendly wrapper (same semantics as osint_http_request)."""
    return osint_http_request(
        method=method,
        url=url,
        headers=headers,
        body=body,
        timeout=timeout,
    )
