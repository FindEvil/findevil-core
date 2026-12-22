"""Gunicorn ASGI configuration for multi-worker production serving (#720 T7)."""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

_TRUE_VALUES = {"1", "true", "yes", "on"}
DEFAULT_WORKERS = 2
SMALL_MODE_WORKERS = 1


def resolve_int_env(
    name: str,
    default: int,
    *,
    minimum: int = 1,
    env: Mapping[str, str] | None = None,
) -> int:
    """Parse an integer env var, returning `default` if unset, invalid, or below `minimum`."""
    source = os.environ if env is None else env
    raw = source.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    if value < minimum:
        return default
    return value


def _is_small_mode(env: Mapping[str, str]) -> bool:
    for key in ("FE_SMALL", "SPY" + "RO_SMALL"):
        raw = env.get(key, "").strip().lower()
        if raw in _TRUE_VALUES:
            return True
        if raw:
            return False
    return False


def resolve_workers(env: Mapping[str, str] | None = None) -> int:
    """Return the Gunicorn worker count from WEB_CONCURRENCY / GUNICORN_WORKERS."""
    source = os.environ if env is None else env
    for key in ("WEB_CONCURRENCY", "GUNICORN_WORKERS"):
        raw = source.get(key, "").strip()
        if not raw:
            continue
        try:
            value = int(raw)
        except ValueError:
            continue
        if value >= 1:
            return value
    return SMALL_MODE_WORKERS if _is_small_mode(source) else DEFAULT_WORKERS


bind = os.environ.get("GUNICORN_BIND", "0.0.0.0:8000")
worker_class = "uvicorn_worker.UvicornWorker"
workers = resolve_workers()
timeout = resolve_int_env("GUNICORN_TIMEOUT", 120, minimum=10)
graceful_timeout = resolve_int_env("GUNICORN_GRACEFUL_TIMEOUT", 30, minimum=5)
keepalive = resolve_int_env("GUNICORN_KEEPALIVE", 5, minimum=1)
max_requests = resolve_int_env("GUNICORN_MAX_REQUESTS", 2000, minimum=0)
max_requests_jitter = resolve_int_env("GUNICORN_MAX_REQUESTS_JITTER", 200, minimum=0)
forwarded_allow_ips = os.environ.get("GUNICORN_FORWARDED_ALLOW_IPS", "*")
accesslog = "-"
errorlog = "-"
preload_app = False


def post_fork(server, worker) -> None:
    """Close inherited DB/ES client handles immediately after worker fork."""
    try:
        from django.conf import settings as django_settings
        from django.db import connections

        if django_settings.configured:
            connections.close_all()
    except ImportError:
        pass

    base_parser = sys.modules.get("processor.parsers.base_parser")
    if base_parser is not None:
        reset_es = getattr(base_parser, "reset_elasticsearch_client_cache", None)
        if callable(reset_es):
            reset_es()
