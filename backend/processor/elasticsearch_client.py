"""Shared Elasticsearch client factory (local http / prod TLS+auth)."""

from __future__ import annotations

import logging
import os
import threading
from typing import Any

from elasticsearch import Elasticsearch

logger = logging.getLogger(__name__)

_ES_CLIENT_LOCK = threading.Lock()
_ES_CLIENT_CACHE: dict[tuple[int, tuple[str, ...]], Elasticsearch] = {}


def reset_elasticsearch_client_cache() -> None:
    """Clear cached per-process Elasticsearch clients (for tests or fork hooks)."""
    with _ES_CLIENT_LOCK:
        _ES_CLIENT_CACHE.clear()


def _es_pool_maxsize() -> int:
    raw = os.environ.get("ES_CLIENT_POOL_MAXSIZE", "").strip()
    if raw.isdigit() and int(raw) > 0:
        return max(4, int(raw))
    return 25


def _hosts_tuple_from_settings() -> tuple[str, ...]:
    try:
        from django.conf import settings

        raw_hosts = getattr(settings, "ELASTICSEARCH_HOSTS", None) or ["http://localhost:9200"]
    except Exception:
        raw_hosts = ["http://localhost:9200"]

    if isinstance(raw_hosts, str):
        return (raw_hosts,)
    return tuple(str(h) for h in raw_hosts) or ("http://localhost:9200",)


def _elasticsearch_connection_kwargs() -> dict[str, Any]:
    """Build TLS/auth kwargs from Django settings and environment."""
    try:
        from django.conf import settings
    except Exception:
        settings = None  # type: ignore[assignment]

    def _setting(name: str, env_key: str, default: str = "") -> str:
        if settings is not None:
            val = getattr(settings, name, None)
            if val is not None and str(val).strip():
                return str(val).strip()
        return (os.environ.get(env_key) or default).strip()

    username = _setting("ELASTICSEARCH_USERNAME", "ELASTICSEARCH_USERNAME")
    password = _setting("ELASTICSEARCH_PASSWORD", "ELASTICSEARCH_PASSWORD")
    api_key = _setting("ELASTICSEARCH_API_KEY", "ELASTICSEARCH_API_KEY")
    ca_certs = _setting("ELASTICSEARCH_CA_CERTS", "ELASTICSEARCH_CA_CERTS")

    kwargs: dict[str, Any] = {}
    if api_key:
        kwargs["api_key"] = api_key
    elif username and password:
        # elasticsearch-py 7.17 accepts ``basic_auth`` in the constructor but does not
        # map it to the transport Authorization header; ``http_auth`` does (#prod ES 401).
        kwargs["http_auth"] = (username, password)
    if ca_certs:
        kwargs["ca_certs"] = ca_certs
        kwargs["verify_certs"] = True
    return kwargs


def create_elasticsearch_client(
    hosts: list[str] | tuple[str, ...] | None = None,
) -> Elasticsearch:
    """Construct a new Elasticsearch client (not pooled). Used by the shared factory."""
    if hosts is None:
        hosts_tuple = _hosts_tuple_from_settings()
    else:
        hosts_tuple = tuple(str(h) for h in hosts)
    conn = _elasticsearch_connection_kwargs()
    # elasticsearch==7.17.13 reads ``timeout`` on client construction; ``request_timeout``
    # is silently ignored there and falls back to the 10s default.
    return Elasticsearch(
        list(hosts_tuple),
        max_retries=3,
        retry_on_timeout=False,
        timeout=35,
        maxsize=_es_pool_maxsize(),
        **conn,
    )


def elasticsearch_client_from_settings() -> Elasticsearch:
    """Return a fork-safe, per-process pooled Elasticsearch client."""
    hosts_tuple = _hosts_tuple_from_settings()

    if not isinstance(Elasticsearch, type):
        # Test mocks patching Elasticsearch should stay isolated per call.
        return create_elasticsearch_client(hosts_tuple)

    cache_key = (os.getpid(), hosts_tuple)
    with _ES_CLIENT_LOCK:
        cached = _ES_CLIENT_CACHE.get(cache_key)
        if cached is not None:
            return cached
        client = create_elasticsearch_client(hosts_tuple)
        _ES_CLIENT_CACHE[cache_key] = client
        return client


def elasticsearch_dsl_connection_kwargs() -> dict[str, Any]:
    """Keyword arguments for elasticsearch_dsl ``connections.create_connection``."""
    hosts = list(_hosts_tuple_from_settings())
    kwargs: dict[str, Any] = {"hosts": hosts}
    kwargs.update(_elasticsearch_connection_kwargs())
    return kwargs


def ensure_elasticsearch_dsl_connection() -> None:
    """Register the default elasticsearch_dsl connection from settings."""
    from elasticsearch_dsl.connections import connections

    connections.create_connection(**elasticsearch_dsl_connection_kwargs())
