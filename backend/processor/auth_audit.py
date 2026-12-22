"""Structured auth audit logging (#668)."""

from __future__ import annotations

from typing import Any

from django.http import HttpRequest

from .models import AuthAuditEvent


def client_ip(request: HttpRequest | None) -> str | None:
    if request is None:
        return None
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip() or None
    raw = request.META.get("REMOTE_ADDR")
    return str(raw) if raw else None


def record_auth_event(
    *,
    event_type: str,
    actor_user_id: int | None = None,
    target_user_id: int | None = None,
    ip_address: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    AuthAuditEvent.objects.create(
        event_type=event_type,
        actor_user_id=actor_user_id,
        target_user_id=target_user_id,
        ip_address=ip_address,
        metadata=metadata or {},
    )
