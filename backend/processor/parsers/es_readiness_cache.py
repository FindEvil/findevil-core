"""Process-local TTL cache for Elasticsearch index, mapping, and alias readiness."""

from __future__ import annotations

import os
import threading
import time
import weakref
from typing import Any

_DEFAULT_READINESS_CACHE_TTL_SECONDS = 300.0
_CACHE_LOCK = threading.Lock()
_CACHE: weakref.WeakKeyDictionary[Any, dict[tuple[int, str, str], float]] = (
    weakref.WeakKeyDictionary()
)


def _readiness_ttl_seconds() -> float:
    raw = os.environ.get("FE_ES_READINESS_CACHE_TTL_SECONDS", "").strip()
    if raw:
        try:
            return float(raw)
        except ValueError:
            pass
    return _DEFAULT_READINESS_CACHE_TTL_SECONDS


def is_es_ready_cached(es: Any, kind: str, key: str) -> bool:
    """Return True when *es* already verified *(kind, key)* in this PID within TTL."""
    if es is None:
        return False
    ttl = _readiness_ttl_seconds()
    if ttl <= 0:
        return False
    pid = os.getpid()
    now = time.monotonic()
    with _CACHE_LOCK:
        try:
            bucket = _CACHE.get(es)
        except TypeError:
            return False
        if not bucket:
            return False
        expires_at = bucket.get((pid, kind, key))
        if expires_at is None:
            return False
        if now >= expires_at:
            bucket.pop((pid, kind, key), None)
            return False
        return True


def mark_es_ready(es: Any, kind: str, key: str) -> None:
    """Record *(kind, key)* as verified for *es* in the current PID."""
    if es is None:
        return
    ttl = _readiness_ttl_seconds()
    if ttl <= 0:
        return
    pid = os.getpid()
    expires_at = time.monotonic() + ttl
    with _CACHE_LOCK:
        try:
            bucket = _CACHE.get(es)
            if bucket is None:
                bucket = {}
                _CACHE[es] = bucket
        except TypeError:
            return
        bucket[(pid, kind, key)] = expires_at


def invalidate_es_ready(es: Any, kind: str | None = None, key: str | None = None) -> None:
    """Clear readiness cache entries for *es* (all entries or matching kind/key)."""
    if es is None:
        return
    with _CACHE_LOCK:
        try:
            bucket = _CACHE.get(es)
        except TypeError:
            return
        if not bucket:
            return
        if kind is None and key is None:
            bucket.clear()
            return
        to_delete = [
            entry
            for entry in bucket
            if (kind is None or entry[1] == kind) and (key is None or entry[2] == key)
        ]
        for entry in to_delete:
            bucket.pop(entry, None)


def clear_es_readiness_cache() -> None:
    """Drop all cached readiness entries across all clients."""
    with _CACHE_LOCK:
        _CACHE.clear()
