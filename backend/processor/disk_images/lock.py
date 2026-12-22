"""Per-System disk-image extract lock with heartbeat (#512).

Separate from the global ``offline_unzip_lock`` (30–90 min TTL). Each System
holds its own lock so one long image extract does not block unrelated unzip
jobs, and heartbeats keep the TTL alive during multi-hour runs.
"""

from __future__ import annotations

import threading
import time
from typing import Callable, Optional

from django.core.cache import cache

from processor.disk_images.constants import (
    DEFAULT_DISK_IMAGE_LOCK_TTL_SECONDS,
    DISK_IMAGE_LOCK_HEARTBEAT_SECONDS,
    DISK_IMAGE_LOCK_KEY_PREFIX,
)


def _lock_ttl_seconds() -> int:
    from django.conf import settings

    return int(
        getattr(
            settings,
            "DISK_IMAGE_LOCK_TTL_SECONDS",
            DEFAULT_DISK_IMAGE_LOCK_TTL_SECONDS,
        )
    )


def disk_image_lock_key(system_id: int) -> str:
    return f"{DISK_IMAGE_LOCK_KEY_PREFIX}{int(system_id)}"


def acquire_disk_image_lock(system_id: int) -> bool:
    key = disk_image_lock_key(system_id)
    holder = cache.get(key)
    if holder == system_id:
        cache.set(key, system_id, timeout=_lock_ttl_seconds())
        return True
    return bool(cache.add(key, system_id, timeout=_lock_ttl_seconds()))


def refresh_disk_image_lock(system_id: int) -> bool:
    key = disk_image_lock_key(system_id)
    if cache.get(key) != system_id:
        return False
    cache.set(key, system_id, timeout=_lock_ttl_seconds())
    return True


def release_disk_image_lock(system_id: int) -> None:
    key = disk_image_lock_key(system_id)
    if cache.get(key) == system_id:
        cache.delete(key)


class DiskImageLockHeartbeat:
    """Background refresher for the per-System extract lock."""

    def __init__(
        self,
        system_id: int,
        *,
        interval_seconds: float = DISK_IMAGE_LOCK_HEARTBEAT_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.system_id = system_id
        self.interval_seconds = interval_seconds
        self._sleep = sleep
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None:
            return

        def _loop() -> None:
            while not self._stop.wait(self.interval_seconds):
                refresh_disk_image_lock(self.system_id)

        self._thread = threading.Thread(
            target=_loop,
            name=f"disk-image-lock-{self.system_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
