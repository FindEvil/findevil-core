"""Helpers for per-user session/JWT invalidation (#668)."""

from __future__ import annotations

from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.utils import timezone

from .models import UserSecurity

User = get_user_model()


def get_or_create_security(user: User) -> UserSecurity:
    sec, _ = UserSecurity.objects.get_or_create(user=user)
    return sec


def invalidate_user_sessions(user: User) -> None:
    """Drop Django sessions for this user immediately."""
    session_keys = []
    for session in Session.objects.filter(expire_date__gte=timezone.now()):
        try:
            data = session.get_decoded()
        except Exception:
            continue
        uid = data.get("_auth_user_id")
        if uid is not None and str(uid) == str(user.pk):
            session_keys.append(session.session_key)
    if session_keys:
        Session.objects.filter(session_key__in=session_keys).delete()


def revoke_user_auth(user: User, *, must_reset_password: bool = False) -> None:
    """Invalidate JWTs and sessions (call after disable or password reset)."""
    sec = get_or_create_security(user)
    sec.bump_token_version()
    if must_reset_password:
        sec.must_reset_password = True
        sec.save(update_fields=["must_reset_password"])
    invalidate_user_sessions(user)
