"""Stage Falcon EDR acquisitions into raw/ for scanner discovery and parsing."""

from __future__ import annotations

import logging
import os
import re
import shutil
from datetime import datetime

from django.conf import settings

from .falcon_acquire import FALCON_RTR_ARCHIVE_PASSWORD, get_system_acquisitions_dir
from .models import AcquisitionJob, System, SystemAcquisition

logger = logging.getLogger(__name__)

_WINDOWS_DRIVE_RE = re.compile(r"^(?:\\\\\?\\)?([A-Za-z]):[/\\]")


def remote_path_to_raw_relative(remote_path: str) -> str | None:
    """
    Map a Windows remote path to a relative path under raw/job_*.

    C:\\Windows\\... -> Content/C/Windows/...
    """
    normalized = (remote_path or "").replace("\\", "/").strip()
    if ".." in normalized:
        return None

    match = _WINDOWS_DRIVE_RE.match(normalized)
    if match:
        drive = match.group(1).upper()
        remainder = normalized[match.end() :].lstrip("/")
        if not remainder:
            return None
        return f"Content/{drive}/{remainder}"

    if normalized.startswith("/"):
        return normalized.lstrip("/")

    return normalized


def _extract_from_acquisition_7z(
    acquisition: SystemAcquisition,
    acquisitions_dir: str,
    local_path: str,
    remote_base: str,
) -> str | None:
    """Extract ``remote_base`` from this acquisition's Falcon 7z archive."""
    extract_dir = os.path.join(
        acquisitions_dir,
        f"staging_extract_{acquisition.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
    )
    os.makedirs(extract_dir, exist_ok=True)
    try:
        from .utils import safe_extract_7z_archive

        safe_extract_7z_archive(
            local_path,
            extract_dir,
            password=FALCON_RTR_ARCHIVE_PASSWORD,
        )
    except ValueError as exc:
        logger.warning("Unsafe 7z member path in %s: %s", local_path, exc)
        return None
    except Exception as exc:
        logger.warning("Could not extract %s: %s", local_path, exc)
        return None
    candidate = os.path.join(extract_dir, remote_base)
    if os.path.isfile(candidate):
        return candidate
    files = [
        os.path.join(extract_dir, name)
        for name in os.listdir(extract_dir)
        if os.path.isfile(os.path.join(extract_dir, name))
    ]
    return files[0] if len(files) == 1 else None


def _resolve_source_file(acquisition: SystemAcquisition, acquisitions_dir: str) -> str | None:
    """Locate extracted file for an acquisition (extracted dir or 7z archive)."""
    remote_base = os.path.basename(acquisition.remote_path.replace("\\", "/"))
    local_path = acquisition.local_path

    # Prefer acquisition-specific sources so same-basename files from other jobs
    # cannot win via a global newest-first extracted_* scan.
    if local_path and os.path.isfile(local_path):
        if local_path.lower().endswith(".7z"):
            return _extract_from_acquisition_7z(
                acquisition, acquisitions_dir, local_path, remote_base
            )
        return local_path

    if acquisitions_dir and os.path.isdir(acquisitions_dir):
        extract_dirs = sorted(
            [
                os.path.join(acquisitions_dir, name)
                for name in os.listdir(acquisitions_dir)
                if name.startswith("extracted_")
                and os.path.isdir(os.path.join(acquisitions_dir, name))
            ],
            reverse=True,
        )
        for extract_dir in extract_dirs:
            candidate = os.path.join(extract_dir, remote_base)
            if os.path.isfile(candidate):
                return candidate

    return None


def stage_edr_job_to_raw(job: AcquisitionJob, system: System) -> dict:
    """
    Copy successful job acquisitions into raw/job_{id}_{timestamp}/.

    Returns staging metadata for job.summary.
    """
    acquisitions_dir = get_system_acquisitions_dir(system)
    raw_base = os.path.join(
        settings.MEDIA_ROOT,
        system.organization.folder_path,
        system.folder_path,
        "raw",
    )
    # Reuse job.storage_folder so staged paths match KPI linkage and cloud upload keys.
    if job.storage_folder:
        folder_name = job.storage_folder
    else:
        folder_name = f"job_{job.id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        job.storage_folder = folder_name
        job.save(update_fields=["storage_folder"])
    raw_folder = os.path.join(raw_base, folder_name)
    os.makedirs(raw_folder, exist_ok=True)

    acquisitions = SystemAcquisition.objects.filter(
        job=job,
        status=SystemAcquisition.STATUS_SUCCESS,
    )

    copied = 0
    skipped = 0
    errors: list[str] = []

    for acquisition in acquisitions:
        rel_path = remote_path_to_raw_relative(acquisition.remote_path)
        if not rel_path:
            skipped += 1
            errors.append(f"Invalid remote path: {acquisition.remote_path}")
            continue

        source = _resolve_source_file(acquisition, acquisitions_dir)
        if not source:
            skipped += 1
            errors.append(f"No source file for {acquisition.remote_path}")
            continue

        dest = os.path.join(raw_folder, rel_path)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            shutil.copy2(source, dest)
            copied += 1
        except OSError as exc:
            skipped += 1
            errors.append(f"Copy failed for {acquisition.remote_path}: {exc}")

    status = "complete" if copied > 0 else "failed"
    if copied > 0 and skipped > 0:
        status = "partial"

    return {
        "raw_folder": raw_folder,
        "staging_status": status,
        "staging_copied": copied,
        "staging_skipped": skipped,
        "staging_errors": errors[:20],
    }
