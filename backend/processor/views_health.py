"""Unauthenticated liveness probe for Compose healthchecks and deploy smoke tests."""

from __future__ import annotations

from django.conf import settings
from django.db import connection
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response


def _ping_database() -> bool:
    try:
        connection.ensure_connection()
        return connection.is_usable()
    except Exception:
        return False


def _ping_redis() -> bool:
    try:
        import redis
    except ImportError:
        return False
    try:
        client = redis.Redis(
            host=settings.REDIS_HOST,
            port=settings.REDIS_PORT,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        return bool(client.ping())
    except Exception:
        return False


def demo_mode_enabled() -> bool:
    """True when this process was started with FE_SMALL=1 (legacy alias honored). Read at request time."""
    from processor.fe_env import fe_small

    return fe_small()


@api_view(["GET"])
@permission_classes([AllowAny])
def health(request):
    """GET /api/health — database + Redis ping. No auth. No secrets in the body."""
    database_ok = _ping_database()
    redis_ok = _ping_redis()
    payload = {
        "status": "ok" if database_ok and redis_ok else "unhealthy",
        "database": "ok" if database_ok else "error",
        "redis": "ok" if redis_ok else "error",
        "demo_mode": demo_mode_enabled(),
    }
    if database_ok and redis_ok:
        return Response(payload, status=status.HTTP_200_OK)
    return Response(payload, status=status.HTTP_503_SERVICE_UNAVAILABLE)
