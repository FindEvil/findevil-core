"""Parse summary linkage between acquisition artifacts and ProcessedFile rows."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Callable

from django.core.cache import cache
from django.utils import timezone

from .browser_db_grouping import is_supporting_browser_db_path
from .models import AcquisitionArtifact, AcquisitionJob, ProcessedFile, System
from .registry_hive_grouping import is_supporting_registry_log_path

logger = logging.getLogger(__name__)

TERMINAL_ARTIFACT_STATUSES = frozenset({"success", "failed", "skipped"})
TERMINAL_PARSE_STATUSES = frozenset({"COMPLETED", "PARTIAL", "FAILED", "UNSUPPORTED"})
INCOMPLETE_PARSE_STATUSES = frozenset({"PARSING", "PENDING"})

STALE_PARSING_MESSAGE = (
    "Parser did not complete (stale — background worker may have stopped or timed out)"
)
STALE_PENDING_MESSAGE = (
    "Parser did not start (stale — task may have been lost from the Celery queue)"
)

PARSE_STATUS_FROM_PROCESSED = {
    "PENDING": "pending",
    "PARSING": "parsing",
    "COMPLETED": "complete",
    "FAILED": "failed",
}

# PAT-002: parser_name / file_type aliases → (area key, display name)
ARTIFACT_AREA_ALIASES: dict[str, tuple[str, str]] = {
    "mft": ("mft", "MFT"),
    "mft2es": ("mft", "MFT"),
    "evtx": ("evtx", "EVTX"),
    "usn": ("usn", "USN"),
    "usnjrnl": ("usn", "USN"),
    "registry": ("registry", "REGISTRY"),
    "mplog": ("mplog", "MPLOG"),
    "defender": ("mplog", "MPLOG"),
    "console_history": ("powershell", "POWERSHELL"),
    "powershell": ("powershell", "POWERSHELL"),
    "prefetch": ("prefetch", "PREFETCH"),
    "prefetch2es": ("prefetch", "PREFETCH"),
    "ual": ("ual", "UAL"),
    "ual2es": ("ual", "UAL"),
    "useraccesslogging": ("ual", "UAL"),
    "shellbags": ("shellbags", "SHELLBAGS"),
    "shellbags2es": ("shellbags", "SHELLBAGS"),
    "lnk": ("lnk", "LNK"),
    "lnk2es": ("lnk", "LNK"),
    "jumplist": ("jumplist", "JUMPLIST"),
    "jumplist2es": ("jumplist", "JUMPLIST"),
    "logfile": ("logfile", "LOGFILE"),
    "logfile2es": ("logfile", "LOGFILE"),
    "browser_activity": ("browser_activity", "BROWSER ACTIVITY"),
    "browser_activity2es": ("browser_activity", "BROWSER ACTIVITY"),
    "activities_cache": ("activities_cache", "ACTIVITIES CACHE"),
    "activities_cache2es": ("activities_cache", "ACTIVITIES CACHE"),
    "srum": ("srum", "SRUM"),
    "srum2es": ("srum", "SRUM"),
    "mpenginedb": ("mpenginedb", "MPENGINEDB"),
    "mpenginedb2es": ("mpenginedb", "MPENGINEDB"),
    "memory": ("memory", "MEMORY"),
    "memory2es": ("memory", "MEMORY"),
    "iis": ("iis", "IIS"),
    "iis2es": ("iis", "IIS"),
}


# Heartbeat-quiet Parses are reclaimed; poison after this many stranded requeues.
PARSE_HEARTBEAT_QUIET_SECONDS = 120
PENDING_MAX_WAIT_SECONDS = 30 * 60
PARSE_ERROR_RETRY_LIMIT = 3
STRANDED_RECLAIM_LIMIT = 4

# Kept for KPI tests and size-aware display; reclaim uses heartbeat, not wall clock.
LARGE_PARSE_BYTES = 100 * 1024 * 1024
LARGE_PARSE_STALE_SECONDS = 2 * 60 * 60


def _stale_timeout_seconds(processed_file: ProcessedFile | None = None) -> int:
    """Quiet window before a Parse is treated as stranded (heartbeat, not file size)."""
    del processed_file
    return PARSE_HEARTBEAT_QUIET_SECONDS


def _stale_parsing_cutoff(processed_file: ProcessedFile | None = None):
    return timezone.now() - timedelta(seconds=_stale_timeout_seconds(processed_file))


def _liveness_at(processed_file: ProcessedFile):
    return processed_file.heartbeat_at or processed_file.started_at


def _is_heartbeat_quiet(processed_file: ProcessedFile, now=None) -> bool:
    """True when the worker has not touched the row within the quiet window."""
    ts = _liveness_at(processed_file)
    if ts is None:
        return False
    now = now or timezone.now()
    return ts < now - timedelta(seconds=PARSE_HEARTBEAT_QUIET_SECONDS)


def _has_active_parsing_workers(now=None) -> bool:
    """True when at least one worker has recorded a fresh PARSING heartbeat."""
    now = now or timezone.now()
    cutoff = now - timedelta(seconds=PARSE_HEARTBEAT_QUIET_SECONDS)
    return ProcessedFile.objects.filter(
        status="PARSING",
        heartbeat_at__gte=cutoff,
    ).exists()


def _is_pending_queue_wait_active(
    processed_file: ProcessedFile,
    *,
    workers_active: bool,
    now,
) -> bool:
    """Avoid reclaiming/poisoning queued PENDING rows while workers are busy."""
    if not workers_active:
        return False
    ts = _liveness_at(processed_file)
    if ts is None:
        return True
    return ts >= now - timedelta(seconds=PENDING_MAX_WAIT_SECONDS)


def _is_stale_incomplete(processed_file: ProcessedFile, now=None) -> bool:
    """True when a PARSING/PENDING row looks stranded (quiet heartbeat)."""
    return _is_heartbeat_quiet(processed_file, now=now)


def _is_stale_failure_message(error_message: str | None) -> bool:
    text = error_message or ""
    return text in (STALE_PARSING_MESSAGE, STALE_PENDING_MESSAGE) or "stale" in text.lower()


def _parses_blocking_host_readiness_qs(system_id: int):
    from processor.memory.constants import MEMORY_PARSER_NAME

    return ProcessedFile.objects.filter(system_id=system_id).exclude(
        parser_name=MEMORY_PARSER_NAME,
    )


def _stranded_reclaim_limit_for(processed_file: ProcessedFile) -> int:
    """Max parse attempts before reclaim stops and stale rows are marked FAILED."""
    from processor.memory.constants import MEMORY_PARSER_NAME, memory_engine_max_parse_attempts

    if processed_file.parser_name == MEMORY_PARSER_NAME:
        return memory_engine_max_parse_attempts()
    return STRANDED_RECLAIM_LIMIT


def _should_reclaim_failed(processed_file: ProcessedFile, now=None) -> bool:
    from processor.memory.reclaim import memory_failure_retryable

    now = now or timezone.now()
    if not memory_failure_retryable(processed_file):
        return False
    # Deterministic parse failures are quarantined and must not be retried.
    if getattr(processed_file, "quarantined", False):
        error_class = (getattr(processed_file, "error_class", "") or "").lower()
        if error_class in {"parse", "unsupported"}:
            return False
    ts = processed_file.completed_at or processed_file.heartbeat_at or processed_file.started_at
    if ts is None or ts < now - timedelta(hours=24):
        return False
    attempts = processed_file.parse_attempts or 0
    if _is_stale_failure_message(processed_file.error_message):
        return attempts < STRANDED_RECLAIM_LIMIT
    return attempts < PARSE_ERROR_RETRY_LIMIT


def reclaim_stranded_parses_for_system(system_id: int) -> int:
    """Re-queue quiet PENDING/PARSING and retryable FAILED Parses. Returns requeue count."""
    from processor.tasks import enqueue_parser_for_processed_file

    now = timezone.now()
    workers_active = _has_active_parsing_workers(now=now)
    requeued = 0
    rows = ProcessedFile.objects.filter(
        system_id=system_id,
        status__in=("PENDING", "PARSING", "FAILED"),
    )
    for processed_file in rows:
        if processed_file.status in ("PENDING", "PARSING"):
            if processed_file.status == "PENDING" and _is_pending_queue_wait_active(
                processed_file, workers_active=workers_active, now=now
            ):
                continue
            if not _is_heartbeat_quiet(processed_file, now=now):
                continue
            from processor.memory.constants import MEMORY_PARSER_NAME
            from processor.memory.reclaim import memory_failure_retryable

            limit = _stranded_reclaim_limit_for(processed_file)
            if (processed_file.parse_attempts or 0) >= limit:
                continue
            if processed_file.parser_name == MEMORY_PARSER_NAME and not memory_failure_retryable(
                processed_file
            ):
                continue
        elif processed_file.status == "FAILED":
            if not _should_reclaim_failed(processed_file, now=now):
                continue
        else:
            continue
        try:
            enqueue_parser_for_processed_file(processed_file)
        except Exception:
            logger.exception(
                "Reclaim enqueue failed for ProcessedFile %s on system %s",
                processed_file.id,
                system_id,
            )
            continue
        requeued += 1
    return requeued


def _poison_stale_row(
    processed_file: ProcessedFile,
    default_message: str,
    now,
) -> None:
    """Mark an exhausted stale row FAILED + quarantined and bump generation."""
    reason = processed_file.error_message or default_message
    processed_file.status = "FAILED"
    processed_file.error_message = reason
    processed_file.completed_at = processed_file.completed_at or now
    processed_file.quarantined = True
    processed_file.error_class = processed_file.error_class or "stale"
    processed_file.quarantine_reason = processed_file.quarantine_reason or reason
    processed_file.parse_generation = (processed_file.parse_generation or 0) + 1
    processed_file.save(
        update_fields=[
            "status",
            "error_message",
            "completed_at",
            "quarantined",
            "error_class",
            "quarantine_reason",
            "parse_generation",
        ]
    )


def reconcile_stale_parsing_files_for_system(system_id: int) -> int:
    """
    Poison quiet PENDING/PARSING rows that have exhausted stranded reclaim attempts.

    Live Parses with a fresh heartbeat are left alone. Quiet rows under the
    reclaim limit are handled by ``reclaim_stranded_parses_for_system``.

    Returns the number of rows updated.
    """
    updated = 0
    now = timezone.now()
    workers_active = _has_active_parsing_workers(now=now)
    stale_parsing = ProcessedFile.objects.filter(
        system_id=system_id,
        status="PARSING",
        started_at__isnull=False,
    )
    for processed_file in stale_parsing:
        if not _is_stale_incomplete(processed_file, now=now):
            continue
        limit = _stranded_reclaim_limit_for(processed_file)
        if (processed_file.parse_attempts or 0) < limit:
            continue
        _poison_stale_row(processed_file, STALE_PARSING_MESSAGE, now)
        updated += 1

    stale_pending = ProcessedFile.objects.filter(
        system_id=system_id,
        status="PENDING",
        started_at__isnull=False,
    )
    for processed_file in stale_pending:
        if _is_pending_queue_wait_active(processed_file, workers_active=workers_active, now=now):
            continue
        if not _is_stale_incomplete(processed_file, now=now):
            continue
        limit = _stranded_reclaim_limit_for(processed_file)
        if (processed_file.parse_attempts or 0) < limit:
            continue
        _poison_stale_row(processed_file, STALE_PENDING_MESSAGE, now)
        updated += 1
    return updated


def incomplete_parse_count_for_system(system_id: int) -> int:
    """Count ProcessedFile rows still queued (PENDING) or actively parsing."""
    return (
        _parses_blocking_host_readiness_qs(system_id)
        .filter(
            status__in=INCOMPLETE_PARSE_STATUSES,
        )
        .count()
    )


def remaining_incomplete_after_finishing_file(
    system_id: int,
    processed_file: ProcessedFile,
    *,
    exclude_parser_names: tuple[str, ...] = (),
) -> int:
    """Incomplete parse rows blocking system ready, excluding a row finishing in this worker.

    ``process_parser_task`` sets terminal status in memory before persisting it in
    ``finally``. Count both PENDING and PARSING in the database, but treat the
    current row as done once it has reached a terminal status in memory.
    """
    remaining = incomplete_parse_count_for_system(system_id)
    if processed_file.parser_name in exclude_parser_names:
        return remaining
    if processed_file.status not in TERMINAL_PARSE_STATUSES:
        return remaining
    still_incomplete_in_db = (
        _parses_blocking_host_readiness_qs(system_id)
        .filter(
            pk=processed_file.pk,
            status__in=INCOMPLETE_PARSE_STATUSES,
        )
        .exists()
    )
    if still_incomplete_in_db:
        return max(0, remaining - 1)
    return remaining


def reconcile_system_parsing_terminal_state(system_id: int) -> bool:
    """
    When no ProcessedFile rows remain PARSING or PENDING, set System status from terminal parse rows.

    Returns True when System.status or processing_progress was updated.
    """
    try:
        system = System.objects.get(id=system_id)
    except System.DoesNotExist:
        return False

    blocking = _parses_blocking_host_readiness_qs(system_id)
    if blocking.filter(status__in=INCOMPLETE_PARSE_STATUSES).exists():
        return False

    completed_count = blocking.filter(status__in=("COMPLETED", "PARTIAL")).count()
    failed_count = blocking.filter(status__in=("FAILED", "UNSUPPORTED")).count()
    terminal_count = completed_count + failed_count
    if terminal_count == 0:
        return False

    progress = round((completed_count / terminal_count) * 100)
    if completed_count > 0:
        new_status = "Ready for Analysis"
    else:
        new_status = "Parsing Failed"

    update_fields: list[str] = []
    if system.processing_progress != progress:
        system.processing_progress = progress
        update_fields.append("processing_progress")
    if system.status != new_status:
        system.status = new_status
        update_fields.append("status")
    if not update_fields:
        return False
    system.save(update_fields=update_fields)
    return True


def reconcile_parsing_state_for_system(system_id: int, *, reclaim: bool = True) -> int:
    """Poison exhausted Parses, optionally reclaim, then update Host parse status.

    ``reclaim=True`` enqueues Celery work (beat / operator retry). Host HTTP GETs
    must use ``reconcile_parsing_state_for_read`` so a hung broker cannot hide
    Host information.
    """
    requeued = reclaim_stranded_parses_for_system(system_id) if reclaim else 0
    stale_count = reconcile_stale_parsing_files_for_system(system_id)
    reconcile_system_parsing_terminal_state(system_id)
    return requeued + stale_count


def reconcile_parsing_state_for_read(system_id: int) -> int:
    """Best-effort DB status rollup for Host HTTP GETs. Never enqueues, never raises."""
    try:
        return reconcile_parsing_state_for_system(system_id, reclaim=False)
    except Exception:
        logger.exception("Parse status reconcile skipped for system %s", system_id)
        return 0


def load_processed_files_for_system(system_id: int) -> list[ProcessedFile]:
    return list(ProcessedFile.objects.filter(system_id=system_id))


def artifact_area_for_processed_file(processed_file: ProcessedFile) -> tuple[str, str]:
    """Return PAT-002 (file_type key, display_name) for a ProcessedFile row."""
    for raw in (processed_file.parser_name, processed_file.file_type):
        alias = (raw or "").strip().lower()
        mapped = ARTIFACT_AREA_ALIASES.get(alias)
        if mapped:
            return mapped
    key = (processed_file.file_type or processed_file.parser_name or "").strip().lower()
    if not key:
        return ("other", "OTHER")
    return (key, key.upper())


def _resolved_file_duration_ms(processed_file: ProcessedFile) -> int | None:
    if processed_file.duration_ms is not None:
        return int(processed_file.duration_ms)
    if processed_file.status not in TERMINAL_PARSE_STATUSES:
        return None
    if processed_file.started_at and processed_file.completed_at:
        delta = processed_file.completed_at - processed_file.started_at
        return round(delta.total_seconds() * 1000)
    return None


def _acquisition_size_fallback(
    processed_file: ProcessedFile,
    job: AcquisitionJob,
    artifacts: list[AcquisitionArtifact],
) -> int | None:
    """Historical GET fallback: SystemAcquisition.size_bytes when > 0 (REQ-047)."""
    for artifact in artifacts:
        acquisition = artifact.system_acquisition
        if acquisition is None or not acquisition.size_bytes:
            continue
        if _file_matches_artifact(processed_file, artifact, job):
            return int(acquisition.size_bytes)
    return None


def _resolved_file_size_bytes(
    processed_file: ProcessedFile,
    *,
    fallback_size: int | None = None,
) -> int | None:
    if processed_file.size_bytes is not None:
        return int(processed_file.size_bytes)
    if fallback_size is not None:
        return int(fallback_size)
    return None


def aggregate_parse_kpis(
    matched: list[ProcessedFile],
    *,
    size_by_file_id: dict[int, int | None] | None = None,
) -> dict[str, int | None]:
    """Roll up size (unique path), span duration, and work duration.

    Unknown metrics are JSON null. PENDING rows with no size are excluded from
    the unique-path size set rather than poisoning it (REQ-028).
    """
    resolved_sizes: dict[str, int | None] = {}
    for processed_file in matched:
        if size_by_file_id is not None and processed_file.id in size_by_file_id:
            size = size_by_file_id[processed_file.id]
        else:
            size = _resolved_file_size_bytes(processed_file)
        if processed_file.status == "PENDING" and size is None:
            continue
        path = processed_file.file_path
        current = resolved_sizes.get(path)
        if path not in resolved_sizes:
            resolved_sizes[path] = size
        elif current is None and size is not None:
            resolved_sizes[path] = size

    if not resolved_sizes:
        size_bytes: int | None = None
    elif any(value is None for value in resolved_sizes.values()):
        size_bytes = None
    else:
        size_bytes = sum(int(value or 0) for value in resolved_sizes.values())

    work_values = [
        duration
        for duration in (_resolved_file_duration_ms(pf) for pf in matched)
        if duration is not None
    ]
    work_duration_ms: int | None = sum(work_values) if work_values else None

    statuses = {pf.status for pf in matched}
    span_ready = bool(matched) and statuses.issubset(TERMINAL_PARSE_STATUSES)
    duration_ms: int | None = None
    if span_ready:
        started_times = [pf.started_at for pf in matched if pf.started_at]
        completed_times = [pf.completed_at for pf in matched if pf.completed_at]
        if started_times and completed_times:
            delta = max(completed_times) - min(started_times)
            duration_ms = round(delta.total_seconds() * 1000)

    return {
        "size_bytes": size_bytes,
        "duration_ms": duration_ms,
        "work_duration_ms": work_duration_ms,
    }


def parse_by_type_from_files(
    matched: list[ProcessedFile],
    *,
    size_by_file_id: dict[int, int | None] | None = None,
) -> list[dict[str, Any]]:
    grouped: dict[str, list[ProcessedFile]] = {}
    display_names: dict[str, str] = {}
    for processed_file in matched:
        area_key, display_name = artifact_area_for_processed_file(processed_file)
        grouped.setdefault(area_key, []).append(processed_file)
        display_names[area_key] = display_name

    items: list[dict[str, Any]] = []
    for area_key, files in grouped.items():
        kpis = aggregate_parse_kpis(files, size_by_file_id=size_by_file_id)
        items.append(
            {
                "file_type": area_key,
                "display_name": display_names[area_key],
                "files_total": len(files),
                "files_completed": sum(1 for pf in files if pf.status == "COMPLETED"),
                "files_failed": sum(1 for pf in files if pf.status == "FAILED"),
                "files_parsing": sum(1 for pf in files if pf.status == "PARSING"),
                "files_pending": sum(1 for pf in files if pf.status == "PENDING"),
                "size_bytes": kpis["size_bytes"],
                "duration_ms": kpis["duration_ms"],
                "work_duration_ms": kpis["work_duration_ms"],
                "records_indexed": sum(pf.records_processed for pf in files),
                "records_failed": sum(pf.failed_records for pf in files),
            }
        )
    items.sort(key=lambda row: (-int(row["records_indexed"]), str(row["file_type"])))
    return items


def _size_by_file_id_for_job(
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
    artifacts: list[AcquisitionArtifact],
    *,
    file_index: _ProcessedFileIndex | None = None,
    file_index_factory: Callable[[], _ProcessedFileIndex] | None = None,
) -> dict[int, int | None]:
    mapping: dict[int, int | None] = {}
    has_missing_size = False
    for processed_file in processed_files:
        if processed_file.size_bytes is not None:
            mapping[processed_file.id] = int(processed_file.size_bytes)
        else:
            mapping[processed_file.id] = None
            has_missing_size = True

    if not has_missing_size:
        return mapping

    artifacts_with_size = [
        artifact
        for artifact in artifacts
        if artifact.system_acquisition is not None and artifact.system_acquisition.size_bytes
    ]
    if not artifacts_with_size:
        return mapping

    index = file_index or (
        file_index_factory()
        if file_index_factory is not None
        else _ProcessedFileIndex(job, processed_files)
    )
    for artifact in artifacts_with_size:
        acq_size = int(artifact.system_acquisition.size_bytes)
        for processed_file in index.match_artifact(artifact, dedupe=False):
            if mapping.get(processed_file.id) is None:
                mapping[processed_file.id] = acq_size
    return mapping


def _file_job_fk_allows(processed_file: ProcessedFile, job: AcquisitionJob) -> bool:
    job_id = getattr(processed_file, "acquisition_job_id", None)
    if job_id is None:
        return True
    return job_id == job.id


def _normalize_path_for_match(path: str) -> str:
    return path.replace("\\", "/").lower().strip("/")


def _artifact_path_candidates(artifact: AcquisitionArtifact, job: AcquisitionJob) -> list[str]:
    """Normalized path suffixes that identify this artifact's file on disk."""
    candidates: list[str] = []
    remote = (artifact.remote_path or "").strip()
    if not remote:
        return candidates

    normalized_remote = _normalize_path_for_match(remote)
    candidates.append(normalized_remote)

    if ":" in remote or remote.startswith("\\\\"):
        from .registry_staging import remote_path_to_raw_relative

        staged = remote_path_to_raw_relative(remote)
        if staged:
            candidates.append(_normalize_path_for_match(staged))
            if job.storage_folder:
                candidates.append(_normalize_path_for_match(f"{job.storage_folder}/{staged}"))

    acquisition = artifact.system_acquisition
    if acquisition and acquisition.local_filename:
        local_name = acquisition.local_filename.strip()
        if local_name:
            candidates.append(_normalize_path_for_match(local_name))

    # Preserve order, drop duplicates.
    seen: set[str] = set()
    unique: list[str] = []
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            unique.append(candidate)
    return unique


def _expected_parser_names(artifact: AcquisitionArtifact) -> frozenset[str] | None:
    """Parser(s) that should have run for this artifact label, or None if unknown."""
    remote = (artifact.remote_path or "").strip().lower()
    if remote.endswith(".evtx"):
        return frozenset({"evtx"})
    if remote.endswith((".dat", ".hve")) or remote.endswith(".old"):
        label = (artifact.label or "").strip().lower()
        if label.startswith("shellbags") or "shellbags parser" in label:
            return frozenset({"shellbags2es"})
        if label.startswith("registry") or "amcache" in label:
            return frozenset({"registry"})
    if remote.endswith("$mft") or remote == "mft":
        return frozenset({"mft", "mft2es"})

    label = (artifact.label or "").strip().lower()
    if not label:
        return None
    if label.startswith("shellbags") or "shellbags parser" in label:
        return frozenset({"shellbags2es"})
    if label.startswith("registry"):
        return frozenset({"registry"})
    if label.endswith(".evtx") or ".evtx" in label or "eventlog" in label:
        return frozenset({"evtx"})
    if label == "mft" or label.startswith("mft ") or "$mft" in label:
        return frozenset({"mft", "mft2es"})
    if "amcache" in label:
        return frozenset({"registry"})
    if "prefetch" in label:
        return frozenset({"prefetch2es"})
    if "user access logging" in label:
        return frozenset({"ual2es"})
    normalized_label = label.replace("\\", "/")
    normalized_remote = remote.replace("\\", "/")
    if "system32/logfiles" in normalized_label or "system32/logfiles" in normalized_remote:
        return frozenset({"ual2es"})
    if "console history" in label or "powershell" in label:
        return frozenset({"console_history"})
    if "usn" in label or "usnjrnl" in label:
        return frozenset({"usn"})
    if (
        "$logfile" in normalized_label
        or normalized_label.endswith("/logfile")
        or " log file" in label
        or label.startswith("log file")
    ):
        return frozenset({"logfile2es"})
    if "mplog" in label or "defender" in label:
        return frozenset({"mplog"})
    return None


def _processed_file_matches_artifact_path(
    file_path: str,
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
) -> bool:
    candidates = _artifact_path_candidates(artifact, job)
    normalized_file = _normalize_path_for_match(file_path)

    if candidates and any(normalized_file.endswith(candidate) for candidate in candidates):
        return True

    # Flat extracts: basename under this job's raw subfolder (EDR staging or simple layout).
    if job.storage_folder:
        job_marker = f"/raw/{job.storage_folder.lower()}/"
        if job_marker in normalized_file:
            basename_sources = list(candidates)
            if artifact.remote_path:
                basename_sources.append(_normalize_path_for_match(artifact.remote_path))
            structured_file = "/content/" in normalized_file
            for candidate in basename_sources:
                candidate_norm = _normalize_path_for_match(candidate)
                base = os.path.basename(candidate_norm)
                if not base or not normalized_file.endswith(f"/{base}"):
                    if base in ("$mft", "c:$mft") and normalized_file.endswith("/mft"):
                        return True
                    continue
                if "/" in candidate_norm and structured_file:
                    parent_suffix = candidate_norm.rsplit("/", 1)[0]
                    if parent_suffix not in normalized_file:
                        continue
                    if "regback" in candidate_norm and "/regback/" not in normalized_file:
                        continue
                    if "regback" not in candidate_norm and "/regback/" in normalized_file:
                        continue
                return True

    return False


def _processed_file_matches_artifact_parser(
    processed_file: ProcessedFile,
    artifact: AcquisitionArtifact,
) -> bool:
    expected = _expected_parser_names(artifact)
    if expected is None:
        return True
    return processed_file.parser_name in expected


def _dedupe_processed_files(processed_files: list[ProcessedFile]) -> list[ProcessedFile]:
    """Keep the latest ProcessedFile row per (file_path, parser_name)."""
    latest_by_key: dict[tuple[str, str], ProcessedFile] = {}
    for processed_file in processed_files:
        key = (processed_file.file_path, processed_file.parser_name)
        current = latest_by_key.get(key)
        if current is None or processed_file.id > current.id:
            latest_by_key[key] = processed_file
    return sorted(latest_by_key.values(), key=lambda pf: pf.id)


def _file_matches_artifact(
    processed_file: ProcessedFile,
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
) -> bool:
    if not _file_job_fk_allows(processed_file, job):
        return False
    if not _processed_file_matches_artifact_path(processed_file.file_path, artifact, job):
        return False
    return _processed_file_matches_artifact_parser(processed_file, artifact)


def match_processed_files(
    processed_files: list[ProcessedFile],
    keys: list[str],
) -> list[ProcessedFile]:
    if not keys:
        return []
    lowered_keys = [key.lower() for key in keys if key]
    return [
        pf for pf in processed_files if any(key in pf.file_path.lower() for key in lowered_keys)
    ]


@dataclass(frozen=True, slots=True)
class _IndexedProcessedFile:
    pf: ProcessedFile
    norm_path: str
    base: str
    in_job_raw: bool
    structured: bool


class _ProcessedFileIndex:
    """Per-job basename index over ProcessedFile rows for O(A + P) matching."""

    def __init__(self, job: AcquisitionJob, processed_files: list[ProcessedFile]) -> None:
        self.job = job
        self.job_marker = f"/raw/{job.storage_folder.lower()}/" if job.storage_folder else None
        self.by_basename: dict[str, list[_IndexedProcessedFile]] = {}
        self.primary_indexed_hive_basenames: set[str] = set()

        for pf in processed_files:
            if (
                pf.parser_name == "registry"
                and pf.status == "COMPLETED"
                and pf.records_processed > 0
                and not _failure_path_is_backup_copy(pf.file_path)
            ):
                hive_base = _hive_basename_from_path(pf.file_path)
                if hive_base:
                    self.primary_indexed_hive_basenames.add(hive_base)

            if not _file_job_fk_allows(pf, job):
                continue

            norm_path = _normalize_path_for_match(pf.file_path)
            base = os.path.basename(norm_path)
            in_job_raw = bool(self.job_marker and self.job_marker in norm_path)
            structured = "/content/" in norm_path if in_job_raw else False
            entry = _IndexedProcessedFile(
                pf=pf,
                norm_path=norm_path,
                base=base,
                in_job_raw=in_job_raw,
                structured=structured,
            )
            self.by_basename.setdefault(base, []).append(entry)

    def match_artifact(
        self,
        artifact: AcquisitionArtifact,
        *,
        dedupe: bool = True,
    ) -> list[ProcessedFile]:
        candidates = _artifact_path_candidates(artifact, self.job)
        expected_parsers = _expected_parser_names(artifact)

        lookup_bases: set[str] = set()
        for candidate in candidates:
            base = os.path.basename(candidate)
            if base:
                lookup_bases.add(base)
                if base in ("$mft", "c:$mft"):
                    lookup_bases.add("mft")

        flat_checks: list[tuple[str, str | None, bool]] = []
        if self.job_marker:
            basename_sources = list(candidates)
            if artifact.remote_path:
                basename_sources.append(_normalize_path_for_match(artifact.remote_path))
            for source in basename_sources:
                source_norm = _normalize_path_for_match(source)
                base = os.path.basename(source_norm)
                if base:
                    lookup_bases.add(base)
                    if base in ("$mft", "c:$mft"):
                        lookup_bases.add("mft")
                    parent_suffix = source_norm.rsplit("/", 1)[0] if "/" in source_norm else None
                    flat_checks.append((base, parent_suffix, "regback" in source_norm))

        if not lookup_bases:
            return []

        matched: list[ProcessedFile] = []
        for base_key in lookup_bases:
            for entry in self.by_basename.get(base_key, ()):
                if expected_parsers is not None and entry.pf.parser_name not in expected_parsers:
                    continue
                if candidates and any(entry.norm_path.endswith(c) for c in candidates):
                    matched.append(entry.pf)
                    continue
                if entry.in_job_raw and flat_checks:
                    for base, parent_suffix, cand_has_regback in flat_checks:
                        if not entry.norm_path.endswith(f"/{base}"):
                            if base in ("$mft", "c:$mft") and entry.norm_path.endswith("/mft"):
                                matched.append(entry.pf)
                                break
                            continue
                        if parent_suffix is not None and entry.structured:
                            if parent_suffix not in entry.norm_path:
                                continue
                            has_regback_file = "/regback/" in entry.norm_path
                            if cand_has_regback != has_regback_file:
                                continue
                        matched.append(entry.pf)
                        break

        return _dedupe_processed_files(matched) if dedupe else matched


def match_processed_files_for_artifact(
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
) -> list[ProcessedFile]:
    matched = [pf for pf in processed_files if _file_matches_artifact(pf, artifact, job)]
    return _dedupe_processed_files(matched)


def processed_files_for_job(
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
    *,
    artifacts: list[AcquisitionArtifact] | None = None,
) -> list[ProcessedFile]:
    """ProcessedFile rows linked to this job (FK wins; else path heuristics)."""
    matched_ids: set[int] = set()
    matched: list[ProcessedFile] = []
    unlinked: list[ProcessedFile] = []
    for processed_file in processed_files:
        job_id = getattr(processed_file, "acquisition_job_id", None)
        if job_id == job.id:
            matched_ids.add(processed_file.id)
            matched.append(processed_file)
        elif job_id is None:
            unlinked.append(processed_file)

    if not unlinked:
        return matched

    artifact_rows = (
        artifacts if artifacts is not None else sorted(job.artifacts.all(), key=lambda a: a.id)
    )
    if not artifact_rows:
        return matched

    unlinked_index = _ProcessedFileIndex(job, unlinked)
    for artifact in artifact_rows:
        for processed_file in unlinked_index.match_artifact(artifact, dedupe=False):
            if processed_file.id not in matched_ids:
                matched_ids.add(processed_file.id)
                matched.append(processed_file)
    return matched


def matched_processed_files_for_artifact(
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
) -> list[ProcessedFile]:
    """Return ProcessedFile rows linked to one acquisition artifact."""
    if artifact.status != AcquisitionArtifact.STATUS_SUCCESS:
        return []
    return match_processed_files_for_artifact(artifact, job, processed_files)


def serialize_processed_file_summary(
    processed_file: ProcessedFile,
    *,
    size_bytes: int | None = None,
) -> dict[str, Any]:
    """JSON shape for acquisition detail artifact parse KPIs."""
    duration_ms = _resolved_file_duration_ms(processed_file)
    if processed_file.status not in TERMINAL_PARSE_STATUSES:
        duration_ms = None
    resolved_size = (
        int(processed_file.size_bytes) if processed_file.size_bytes is not None else size_bytes
    )
    from processor.memory.constants import MEMORY_PARSER_NAME
    from processor.memory.queue import memory_queue_position

    payload: dict[str, Any] = {
        "id": processed_file.id,
        "file_name": processed_file.file_name,
        "file_path": processed_file.file_path,
        "file_type": processed_file.file_type,
        "parser_name": processed_file.parser_name,
        "status": processed_file.status,
        "records_processed": processed_file.records_processed,
        "failed_records": processed_file.failed_records,
        "error_message": processed_file.error_message or None,
        "started_at": (
            processed_file.started_at.isoformat() if processed_file.started_at else None
        ),
        "completed_at": (
            processed_file.completed_at.isoformat() if processed_file.completed_at else None
        ),
        "size_bytes": resolved_size,
        "duration_ms": duration_ms,
    }
    if processed_file.parser_name == MEMORY_PARSER_NAME:
        payload["memory_queue_position"] = memory_queue_position(processed_file)
    return payload


def _failure_path_is_backup_copy(file_path: str) -> bool:
    normalized = file_path.replace("\\", "/").lower()
    return "/regback/" in normalized


def _is_regback_artifact(artifact: AcquisitionArtifact) -> bool:
    return _failure_path_is_backup_copy(artifact.remote_path or "")


def _hive_basename_from_path(path: str) -> str:
    return os.path.basename(path.replace("\\", "/")).upper()


def _primary_hive_indexed_for_backup(
    artifact: AcquisitionArtifact,
    processed_files: list[ProcessedFile],
) -> bool:
    """True when the live config hive for this RegBack basename has indexed records."""
    if not _is_regback_artifact(artifact):
        return False
    backup_base = _hive_basename_from_path(artifact.remote_path)
    if not backup_base:
        return False
    for processed_file in processed_files:
        if processed_file.parser_name != "registry":
            continue
        if processed_file.status != "COMPLETED" or processed_file.records_processed <= 0:
            continue
        if _failure_path_is_backup_copy(processed_file.file_path):
            continue
        if _hive_basename_from_path(processed_file.file_path) == backup_base:
            return True
    return False


def _aggregate_parse_status(
    matched: list[ProcessedFile],
    *,
    regback_primary_indexed: bool = False,
) -> str:
    if not matched:
        return "not_applicable"
    statuses = {pf.status for pf in matched}
    if "PARSING" in statuses:
        return "parsing"
    if "PENDING" in statuses:
        return "pending"
    indexed = sum(pf.records_processed for pf in matched if pf.status == "COMPLETED")
    if indexed > 0:
        if any(pf.status == "FAILED" and pf.records_processed > 0 for pf in matched):
            return "failed"
        soft_failures = [pf for pf in matched if pf.status == "FAILED"]
        if soft_failures and all(
            pf.records_processed == 0 and _failure_path_is_backup_copy(pf.file_path)
            for pf in soft_failures
        ):
            return "complete"
    if regback_primary_indexed and matched and all(pf.records_processed == 0 for pf in matched):
        return "complete"
    if "FAILED" in statuses:
        return "failed"
    if statuses == {"COMPLETED"}:
        return "complete"
    return "complete"


def _format_parse_summary(records_indexed: int, records_failed: int) -> str:
    return f"{records_indexed:,} indexed / {records_failed} failed"


def aggregate_artifact_parse(
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
    *,
    size_by_file_id: dict[int, int | None] | None = None,
    matched: list[ProcessedFile] | None = None,
    primary_indexed_hives: set[str] | None = None,
) -> dict[str, Any]:
    empty_kpis = {
        "parse_status": "not_applicable",
        "records_indexed": 0,
        "records_failed": 0,
        "size_bytes": None,
        "duration_ms": None,
        "work_duration_ms": None,
    }
    if artifact.status != AcquisitionArtifact.STATUS_SUCCESS:
        return dict(empty_kpis)

    if artifact.remote_path and (
        is_supporting_registry_log_path(artifact.remote_path)
        or is_supporting_browser_db_path(artifact.remote_path)
    ):
        return dict(empty_kpis)

    matched_files = (
        matched
        if matched is not None
        else match_processed_files_for_artifact(artifact, job, processed_files)
    )
    records_indexed = sum(pf.records_processed for pf in matched_files)
    records_failed = sum(pf.failed_records for pf in matched_files)
    if primary_indexed_hives is not None:
        regback_primary_indexed = (
            _is_regback_artifact(artifact)
            and _hive_basename_from_path(artifact.remote_path) in primary_indexed_hives
        )
    else:
        regback_primary_indexed = _primary_hive_indexed_for_backup(artifact, processed_files)
    kpis = aggregate_parse_kpis(matched_files, size_by_file_id=size_by_file_id)
    return {
        "parse_status": _aggregate_parse_status(
            matched_files,
            regback_primary_indexed=regback_primary_indexed,
        ),
        "records_indexed": records_indexed,
        "records_failed": records_failed,
        "size_bytes": kpis["size_bytes"],
        "duration_ms": kpis["duration_ms"],
        "work_duration_ms": kpis["work_duration_ms"],
    }


def compose_artifact_notes(artifact: AcquisitionArtifact, parse_data: dict[str, Any]) -> str:
    records_indexed = parse_data.get("records_indexed", 0) or 0
    records_failed = parse_data.get("records_failed", 0) or 0
    if records_indexed > 0 or records_failed > 0:
        return _format_parse_summary(records_indexed, records_failed)
    if parse_data.get("parse_status") == "complete":
        return "0 indexed / 0 failed"

    if artifact.error:
        return artifact.error

    acquisition = artifact.system_acquisition
    if acquisition:
        if acquisition.cloud_upload_error:
            return acquisition.cloud_upload_error
        if acquisition.cloud_uploaded:
            return "Uploaded to cloud"
        if acquisition.local_filename:
            return acquisition.local_filename

    return "—"


def acquisition_progress_percent(
    job: AcquisitionJob,
    artifacts: list[AcquisitionArtifact] | None = None,
) -> int:
    artifact_rows = artifacts if artifacts is not None else list(job.artifacts.all())
    if artifact_rows:
        terminal = sum(1 for row in artifact_rows if row.status in TERMINAL_ARTIFACT_STATUSES)
        return round((terminal / len(artifact_rows)) * 100)

    summary = job.summary or {}
    total = summary.get("total") or 0
    if total <= 0:
        return 0
    done = (summary.get("succeeded") or 0) + (summary.get("failed") or 0)
    return round((done / total) * 100)


def _aggregate_job_parse_from_files(
    matched: list[ProcessedFile],
    *,
    size_by_file_id: dict[int, int | None] | None = None,
) -> dict[str, Any]:
    if not matched:
        return {
            "parse_status": "not_applicable",
            "parse_summary": None,
            "parse_progress_percent": None,
            "parse_by_type": [],
        }

    records_indexed = sum(pf.records_processed for pf in matched)
    records_failed = sum(pf.failed_records for pf in matched)
    files_total = len(matched)
    files_completed = sum(1 for pf in matched if pf.status == "COMPLETED")
    files_failed = sum(1 for pf in matched if pf.status == "FAILED")
    files_parsing = sum(1 for pf in matched if pf.status == "PARSING")
    files_pending = sum(1 for pf in matched if pf.status == "PENDING")
    kpis = aggregate_parse_kpis(matched, size_by_file_id=size_by_file_id)

    statuses = {pf.status for pf in matched}
    if "PARSING" in statuses:
        job_parse_status = "parsing"
    elif "PENDING" in statuses:
        job_parse_status = "pending"
    elif "FAILED" in statuses and "COMPLETED" in statuses:
        job_parse_status = "partial"
    elif "FAILED" in statuses:
        job_parse_status = "failed"
    elif statuses == {"COMPLETED"}:
        job_parse_status = "complete"
    else:
        job_parse_status = "complete"

    terminal_count = files_completed + files_failed
    parse_progress_percent = round((terminal_count / files_total) * 100)

    return {
        "parse_status": job_parse_status,
        "parse_summary": {
            "records_indexed": records_indexed,
            "records_failed": records_failed,
            "files_total": files_total,
            "files_completed": files_completed,
            "files_failed": files_failed,
            "files_parsing": files_parsing,
            "files_pending": files_pending,
            "size_bytes": kpis["size_bytes"],
            "duration_ms": kpis["duration_ms"],
            "work_duration_ms": kpis["work_duration_ms"],
        },
        "parse_progress_percent": parse_progress_percent,
        "parse_by_type": parse_by_type_from_files(matched, size_by_file_id=size_by_file_id),
    }


def _aggregate_job_parse_from_artifacts(
    artifact_parse_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    linked = [row for row in artifact_parse_rows if row["parse_status"] != "not_applicable"]
    if not linked:
        return {
            "parse_status": "not_applicable",
            "parse_summary": None,
            "parse_progress_percent": None,
            "parse_by_type": [],
        }

    records_indexed = sum(row.get("records_indexed", 0) for row in linked)
    records_failed = sum(row.get("records_failed", 0) for row in linked)

    statuses = {row["parse_status"] for row in linked}
    if "parsing" in statuses:
        job_parse_status = "parsing"
    elif "failed" in statuses:
        job_parse_status = "failed"
    elif statuses == {"complete"}:
        job_parse_status = "complete"
    elif "pending" in statuses:
        job_parse_status = "pending"
    else:
        job_parse_status = "complete"

    terminal_count = sum(1 for row in linked if row["parse_status"] in {"complete", "failed"})
    parse_progress_percent = round((terminal_count / len(linked)) * 100)

    return {
        "parse_status": job_parse_status,
        "parse_summary": {
            "records_indexed": records_indexed,
            "records_failed": records_failed,
            "size_bytes": None,
            "duration_ms": None,
            "work_duration_ms": None,
        },
        "parse_progress_percent": parse_progress_percent,
        "parse_by_type": [],
    }


def apply_parse_progress_fallback(
    job: AcquisitionJob,
    job_parse: dict[str, Any],
    *,
    is_most_recent_completed: bool,
) -> dict[str, Any]:
    """Legacy system-level cache — only used when job has no linked ProcessedFile rows."""
    if job_parse.get("parse_status") not in (None, "not_applicable"):
        return job_parse

    summary = job.summary or {}
    if not is_most_recent_completed or (summary.get("succeeded") or 0) <= 0:
        return job_parse

    cached = cache.get(f"parsing_progress_{job.system_id}")
    if cached is None:
        return job_parse

    progress = int(cached)
    if progress <= 0:
        return job_parse
    if progress >= 100:
        # System-wide cache is not scoped to acquisition jobs. A prior parse can leave
        # 100 here while a new job has no linked ProcessedFile rows yet.
        return job_parse
    return {
        **job_parse,
        "parse_status": "parsing",
        "parse_progress_percent": progress,
    }


def enrich_artifact_payload(
    artifact: AcquisitionArtifact,
    job: AcquisitionJob,
    processed_files: list[ProcessedFile],
    *,
    include_processed_files: bool = False,
    size_by_file_id: dict[int, int | None] | None = None,
    matched: list[ProcessedFile] | None = None,
    primary_indexed_hives: set[str] | None = None,
    parse_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    resolved_matched = matched
    if resolved_matched is None:
        resolved_matched = matched_processed_files_for_artifact(artifact, job, processed_files)
    resolved_parse_data = (
        parse_data
        if parse_data is not None
        else aggregate_artifact_parse(
            artifact,
            job,
            processed_files,
            size_by_file_id=size_by_file_id,
            matched=resolved_matched,
            primary_indexed_hives=primary_indexed_hives,
        )
    )
    payload: dict[str, Any] = {
        **resolved_parse_data,
        "notes": compose_artifact_notes(artifact, resolved_parse_data),
    }
    if include_processed_files:
        payload["processed_files"] = [
            serialize_processed_file_summary(
                pf,
                size_bytes=(size_by_file_id or {}).get(pf.id),
            )
            for pf in resolved_matched
        ]
    return payload


def enrich_job_payload(
    job: AcquisitionJob,
    *,
    include_artifacts: bool,
    processed_files: list[ProcessedFile] | None = None,
    is_most_recent_completed: bool = False,
) -> dict[str, Any]:
    if processed_files is None:
        reconcile_parsing_state_for_read(job.system_id)
    files = (
        processed_files
        if processed_files is not None
        else load_processed_files_for_system(job.system_id)
    )
    artifact_rows = sorted(job.artifacts.all(), key=lambda a: a.id)

    file_index: _ProcessedFileIndex | None = None

    def get_file_index() -> _ProcessedFileIndex:
        nonlocal file_index
        if file_index is None:
            file_index = _ProcessedFileIndex(job, files)
        return file_index

    size_by_file_id = _size_by_file_id_for_job(
        job,
        files,
        artifact_rows,
        file_index_factory=get_file_index,
    )

    acquisition_pct = acquisition_progress_percent(job, artifact_rows)
    job_matched = processed_files_for_job(job, files, artifacts=artifact_rows)
    job_parse = _aggregate_job_parse_from_files(
        job_matched,
        size_by_file_id=size_by_file_id,
    )

    needs_artifact_matching = include_artifacts or job_parse["parse_status"] == "not_applicable"
    matched_by_id: dict[int, list[ProcessedFile]] = {}
    parse_data_by_id: dict[int, dict[str, Any]] = {}
    primary_hives: set[str] | None = None

    if needs_artifact_matching and artifact_rows:
        idx = get_file_index()
        primary_hives = idx.primary_indexed_hive_basenames
        for artifact in artifact_rows:
            if artifact.status != AcquisitionArtifact.STATUS_SUCCESS:
                matched_by_id[artifact.id] = []
            else:
                matched_by_id[artifact.id] = idx.match_artifact(artifact)

    if job_parse["parse_status"] == "not_applicable":
        artifact_parse_rows = []
        for artifact in artifact_rows:
            parse_data = aggregate_artifact_parse(
                artifact,
                job,
                files,
                size_by_file_id=size_by_file_id,
                matched=matched_by_id.get(artifact.id, []),
                primary_indexed_hives=primary_hives,
            )
            parse_data_by_id[artifact.id] = parse_data
            artifact_parse_rows.append(parse_data)
        job_parse = _aggregate_job_parse_from_artifacts(artifact_parse_rows)

    job_parse = apply_parse_progress_fallback(
        job,
        job_parse,
        is_most_recent_completed=is_most_recent_completed,
    )
    job_parse.setdefault("parse_by_type", [])

    payload: dict[str, Any] = {
        "acquisition_progress_percent": acquisition_pct,
        **job_parse,
    }
    if include_artifacts:
        payload["artifact_parse_by_id"] = {
            artifact.id: enrich_artifact_payload(
                artifact,
                job,
                files,
                include_processed_files=True,
                size_by_file_id=size_by_file_id,
                matched=matched_by_id.get(artifact.id, []),
                primary_indexed_hives=primary_hives,
                parse_data=parse_data_by_id.get(artifact.id),
            )
            for artifact in artifact_rows
        }
    return payload


def most_recent_completed_job_id(jobs: list[AcquisitionJob]) -> int | None:
    for job in jobs:
        if (
            job.status
            in {
                AcquisitionJob.STATUS_COMPLETE,
                AcquisitionJob.STATUS_PARTIAL,
            }
            and (job.summary or {}).get("succeeded", 0) > 0
        ):
            return job.id
    return None
