"""Per-user and per-IP login throttling (#668)."""

from __future__ import annotations

from django.core.cache import cache
from rest_framework.exceptions import Throttled

_WINDOW_SECONDS = 900
_MAX_USER_ATTEMPTS = 8
_MAX_IP_ATTEMPTS = 30


def _user_key(username: str) -> str:
    return f"login_throttle:user:{username.lower()}"


def _ip_key(ip: str) -> str:
    return f"login_throttle:ip:{ip}"


def assert_login_allowed(*, username: str, ip_address: str | None) -> None:
    user_count = cache.get(_user_key(username), 0)
    if user_count >= _MAX_USER_ATTEMPTS:
        raise Throttled(detail="Too many login attempts for this account.")
    if ip_address:
        ip_count = cache.get(_ip_key(ip_address), 0)
        if ip_count >= _MAX_IP_ATTEMPTS:
            raise Throttled(detail="Too many login attempts from this address.")


def register_failed_login(*, username: str, ip_address: str | None) -> None:
    cache.set(_user_key(username), cache.get(_user_key(username), 0) + 1, _WINDOW_SECONDS)
    if ip_address:
        cache.set(_ip_key(ip_address), cache.get(_ip_key(ip_address), 0) + 1, _WINDOW_SECONDS)


def register_successful_login(*, username: str, ip_address: str | None) -> None:
    cache.delete(_user_key(username))
    if ip_address:
        cache.delete(_ip_key(ip_address))
