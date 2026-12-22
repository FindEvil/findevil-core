"""Ephemeral Celery worker scratch directories for cloud ingest."""

from __future__ import annotations

import errno
import os
import shutil
from contextlib import contextmanager
from typing import Iterator

from django.conf import settings


class IngestScratchError(OSError):
    """Scratch filesystem cannot satisfy an ingest job (size or free space)."""

    def __init__(self, message: str, *, code: str = "disk_full"):
        self.code = code
        super().__init__(errno.ENOSPC, message)


def free_scratch_bytes(scratch_root: str | None = None) -> int:
    """Return free bytes on the filesystem backing ``INGEST_SCRATCH_ROOT``."""
    root = scratch_root or settings.INGEST_SCRATCH_ROOT
    os.makedirs(root, mode=0o700, exist_ok=True)
    usage = os.statvfs(root)
    return int(usage.f_bavail) * int(usage.f_frsize)


def required_archive_scratch_bytes(archive_size_bytes: int) -> int:
    """Headroom for download plus extract while the archive file remains on scratch."""
    size = max(0, int(archive_size_bytes))
    return size * 2


def assert_ingest_scratch_capacity(
    archive_size_bytes: int | None,
    *,
    scratch_root: str | None = None,
    free_bytes: int | None = None,
) -> None:
    """Fail closed before download when scratch cannot fit the known archive size."""
    if not archive_size_bytes or int(archive_size_bytes) <= 0:
        return
    needed = required_archive_scratch_bytes(int(archive_size_bytes))
    headroom = int(getattr(settings, "INGEST_SCRATCH_MIN_FREE_BYTES", 256 * 1024**2))
    available = free_bytes if free_bytes is not None else free_scratch_bytes(scratch_root)
    if available < needed + headroom:
        raise IngestScratchError(
            "Not enough temporary disk space to extract this archive.",
        )


def scratch_job_dir(job_id: int | str) -> str:
    root = settings.INGEST_SCRATCH_ROOT
    path = os.path.join(root, str(job_id))
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def scratch_archive_path(job_dir: str, filename: str = "archive.zip") -> str:
    return os.path.join(job_dir, filename)


def scratch_raw_folder(job_dir: str) -> str:
    path = os.path.join(job_dir, "raw")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def cleanup_scratch_dir(job_dir: str) -> None:
    if not job_dir:
        return
    root = os.path.realpath(settings.INGEST_SCRATCH_ROOT)
    target = os.path.realpath(job_dir)
    if not target.startswith(root + os.sep) and target != root:
        return
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)


@contextmanager
def scratch_cleanup(job_dir: str) -> Iterator[str]:
    try:
        yield job_dir
    finally:
        cleanup_scratch_dir(job_dir)
