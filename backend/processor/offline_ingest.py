"""Offline Collection package ingest progress and single-unzip lock."""

from __future__ import annotations

import errno
import time
import zipfile
from typing import Callable

from django.core.cache import cache

from .utils import ArchiveSafetyError

UNZIP_LOCK_KEY = "offline_unzip_lock"
UNZIP_LOCK_TTL_SECONDS = 30 * 60  # default; overridden via settings.UNZIP_LOCK_TTL_SECONDS
INGEST_ATTEMPT_KEY = "ingest_worker_attempts:{compressed_file_id}"
INGEST_ATTEMPT_TTL_SECONDS = 60 * 60


def _unzip_lock_ttl_seconds() -> int:
    from django.conf import settings

    return int(getattr(settings, "UNZIP_LOCK_TTL_SECONDS", UNZIP_LOCK_TTL_SECONDS))


PHASE_STORED = "stored"
PHASE_QUEUED = "queued"
PHASE_PREPARING_ARCHIVE = "preparing_archive"
PHASE_UNZIPPING = "unzipping"
PHASE_EXTRACTING_IMAGE = "extracting_image"
PHASE_READING_HOST_DETAILS = "reading_host_details"
PHASE_READY = "ready"
PHASE_FAILED = "failed"


def derive_processing_progress(phase: str, bytes_done: int = 0, bytes_total: int = 0) -> int | None:
    """Map ingest phase + bytes onto the coarse 0–100 processing_progress field."""
    ratio = (bytes_done / bytes_total) if bytes_total > 0 else 0.0
    if phase in {PHASE_STORED, PHASE_QUEUED}:
        return 40
    if phase == PHASE_PREPARING_ARCHIVE:
        return 40 + int(20 * ratio)
    if phase == PHASE_UNZIPPING:
        return 60 + int(35 * ratio)
    if phase == PHASE_EXTRACTING_IMAGE:
        return 60 + int(35 * ratio)
    if phase == PHASE_READING_HOST_DETAILS:
        return 95
    if phase == PHASE_READY:
        return 100
    return None


def set_ingest_progress(
    system,
    *,
    phase: str,
    bytes_done: int = 0,
    bytes_total: int = 0,
    status: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
) -> None:
    progress: dict[str, int | str] = {
        "phase": phase,
        "bytes_done": int(bytes_done),
        "bytes_total": int(bytes_total),
    }
    if error_code:
        progress["error_code"] = str(error_code)
    if error_message:
        progress["error_message"] = str(error_message)
    system.ingest_progress = progress
    derived = derive_processing_progress(phase, bytes_done, bytes_total)
    update_fields = ["ingest_progress"]
    if derived is not None:
        system.processing_progress = derived
        update_fields.append("processing_progress")
    if status is not None:
        system.status = status
        update_fields.append("status")
    system.save(update_fields=update_fields)


def format_ingest_error(exc: Exception) -> tuple[str, str]:
    """Map an extraction exception to a stable error_code and user-facing message."""
    from .storage_backends.scratch import IngestScratchError

    if isinstance(exc, IngestScratchError):
        message = exc.args[-1] if exc.args else str(exc)
        return exc.code, str(message)
    if isinstance(exc, ArchiveSafetyError):
        return exc.code, str(exc)
    if isinstance(exc, zipfile.BadZipFile):
        return "corrupt_archive", "The uploaded file is not a valid or complete ZIP archive."
    if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
        return "disk_full", "Not enough temporary disk space to extract this archive."
    message_lower = str(exc).lower()
    if isinstance(exc, ValueError) and (
        "checksum" in message_lower or "size_bytes" in message_lower
    ):
        return (
            "archive_corrupted",
            "Uploaded archive failed integrity verification. Please retry the upload.",
        )
    if isinstance(exc, RuntimeError) and "unzip slot" in message_lower:
        return (
            "ingest_timeout",
            "Timed out waiting for another extraction to finish. Please retry.",
        )
    if isinstance(exc, RuntimeError) and "restarted repeatedly" in message_lower:
        return (
            "ingest_worker_lost",
            "Ingest workers restarted while preparing this archive, usually due to "
            "low memory or disk space. Retry the upload after freeing worker resources.",
        )
    return (
        "extraction_failed",
        "Extraction failed. Retry the upload or check worker logs for details.",
    )


def record_ingest_worker_attempt(compressed_file_id: int) -> int:
    """Count ingest task starts; used to fail closed after repeated worker SIGKILL/requeue."""
    from django.conf import settings

    ttl = int(getattr(settings, "INGEST_ATTEMPT_TTL_SECONDS", INGEST_ATTEMPT_TTL_SECONDS))
    key = INGEST_ATTEMPT_KEY.format(compressed_file_id=compressed_file_id)
    try:
        return int(cache.incr(key))
    except ValueError:
        cache.set(key, 1, timeout=ttl)
        return 1


def clear_ingest_worker_attempts(compressed_file_id: int) -> None:
    cache.delete(INGEST_ATTEMPT_KEY.format(compressed_file_id=compressed_file_id))


def fail_cloud_ingest(system, compressed_file, exc: Exception) -> None:
    """Record a terminal ingest failure on the system and compressed file."""
    compressed_file.status = "Failed"
    compressed_file.save(update_fields=["status"])
    error_code, error_message = format_ingest_error(exc)
    set_ingest_progress(
        system,
        phase=PHASE_FAILED,
        status="Extraction Failed",
        error_code=error_code,
        error_message=error_message,
    )


def mark_ingest_queued(system) -> None:
    set_ingest_progress(system, phase=PHASE_QUEUED, status="Extracting")


def acquire_unzip_lock(system_id: int) -> bool:
    holder = cache.get(UNZIP_LOCK_KEY)
    if holder == system_id:
        cache.set(UNZIP_LOCK_KEY, system_id, timeout=_unzip_lock_ttl_seconds())
        return True
    return bool(cache.add(UNZIP_LOCK_KEY, system_id, timeout=_unzip_lock_ttl_seconds()))


def release_unzip_lock(system_id: int) -> None:
    if cache.get(UNZIP_LOCK_KEY) == system_id:
        cache.delete(UNZIP_LOCK_KEY)


def wait_for_unzip_lock(
    system,
    *,
    mark_queued: bool = False,
    sleep: Callable[[float], None] = time.sleep,
    timeout_seconds: int | None = None,
    poll_seconds: float = 1.0,
) -> None:
    ttl = timeout_seconds if timeout_seconds is not None else _unzip_lock_ttl_seconds()
    deadline = time.monotonic() + ttl
    while time.monotonic() < deadline:
        if acquire_unzip_lock(system.id):
            return
        if mark_queued:
            mark_ingest_queued(system)
        sleep(poll_seconds)
    raise RuntimeError("Timed out waiting for an unzip slot")
