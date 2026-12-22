import importlib
import json
import logging
import os
import threading
import traceback
import zipfile
from dataclasses import asdict
from pathlib import Path

from asgiref.sync import async_to_sync
from celery import shared_task
from channels.layers import get_channel_layer
from django.conf import settings
from django.core.cache import cache
from django.utils import timezone
from elasticsearch.exceptions import ConnectionError as ESConnectionError
from elasticsearch.exceptions import ConnectionTimeout

from .models import AcquisitionJob, CompressedFile, ProcessedFile, System, SystemAcquisition
from .scanner_discovery import discover_scannable_artifacts, find_scanner_configs
from .utils import extract_files

SYSTEM_STATUS_AWAITING_CONFIRMATION = "Awaiting Confirmation"
NON_ASSIGNABLE_IPS = frozenset({"0.0.0.0", "127.0.0.1", "255.255.255.255"})

logger = logging.getLogger(__name__)

try:
    from django.db import OperationalError as DjangoOperationalError
except ImportError:  # pragma: no cover
    DjangoOperationalError = ()  # type: ignore[misc, assignment]

TRANSIENT_PARSER_EXCEPTIONS = (
    ConnectionError,
    TimeoutError,
    OSError,
    ESConnectionError,
    ConnectionTimeout,
    *((DjangoOperationalError,) if DjangoOperationalError else ()),
)


def _celery_task_request_id(task) -> str | None:
    """Return Celery task id when the task is running inside a real broker request."""
    request = getattr(task, "request", None)
    task_id = getattr(request, "id", None) if request is not None else None
    if task_id is None:
        return None
    text = str(task_id).strip()
    return text or None


def _safe_update_task_state(task, *, state: str, meta: dict) -> None:
    """Avoid Celery backend errors when tests call Task.run() without a request id."""
    task_id = _celery_task_request_id(task)
    if not task_id:
        return
    task.update_state(state=state, meta=meta)


def _parser_result_error(result) -> str | None:
    """Prefer ParserResult.error, then parsed_data['error'] from ES upload failures."""
    if result is None:
        return None
    explicit = getattr(result, "error", None)
    if explicit:
        return str(explicit)
    parsed = getattr(result, "parsed_data", None)
    if isinstance(parsed, dict):
        nested = parsed.get("error")
        if nested:
            return str(nested)
    return None


def _should_mark_parser_failed(task, exc: BaseException) -> bool:
    """Return True when a parser exception should mark ProcessedFile FAILED."""
    from .parse_file_status import classify_exception, is_transient_error_class

    error_class = classify_exception(exc)
    if not is_transient_error_class(error_class) and not isinstance(
        exc, TRANSIENT_PARSER_EXCEPTIONS
    ):
        return True
    if not isinstance(exc, TRANSIENT_PARSER_EXCEPTIONS):
        # Deterministic parse errors: fail immediately (no Celery retry).
        return True
    return task.request.retries >= task.max_retries


def pick_assignable_ip(ip_addresses, fallback=None):
    """Return the first routable IP from registry extraction."""
    for ip in ip_addresses or []:
        if ip and ip not in NON_ASSIGNABLE_IPS:
            return ip
    if fallback and fallback not in NON_ASSIGNABLE_IPS:
        return fallback
    return None


def _get_system_raw_folder(system: System) -> str:
    return os.path.join(
        settings.MEDIA_ROOT,
        system.organization.folder_path,
        system.folder_path,
        "raw",
    )


def _extract_system_info_from_raw(system: System, raw_folder: str) -> None:
    """Extract registry/metadata into the System record (shared by full and deferred pipelines)."""
    if system.system_info_extracted:
        return

    try:
        from .system_info_extractor import SystemInfoExtractor

        logger.info(
            f"Extracting system information for {system.name} - this will run before file parsing"
        )

        from .hostname_history import merge_hostname_history_entries
        from .registry_info_parser import sanitize_registry_text

        extractor = SystemInfoExtractor(raw_folder)
        system_info = extractor.extract_info()

        extracted_hostname = sanitize_registry_text(system_info.get("hostname") or "").strip()
        if extracted_hostname:
            system.hostname = extracted_hostname
        system.hostname_history = merge_hostname_history_entries(
            system.hostname_history,
            system_info.get("hostname_history", []),
        )
        system.os_version = sanitize_registry_text(system_info.get("os_version", ""))
        system.os_display_name = sanitize_registry_text(system_info.get("os_display_name", ""))
        system.ip_addresses = system_info.get("ip_addresses", [])
        system.network_interfaces = system_info.get("network_interfaces", [])
        system.domain = sanitize_registry_text(system_info.get("domain", ""))
        system.domain_info = system_info.get("domain_info", {})
        system.system_metadata = system_info.get("metadata", {})
        system.vpn_config = system_info.get("vpn_config", {})
        system.network_profiles = system_info.get("network_profiles", [])
        system.system_info_extracted = True
        system.system_info_source = "registry"

        try:
            from .network_entity_discovery import NetworkEntityDiscovery

            logger.info(f"Discovering network entities for {system.name}")
            discovery = NetworkEntityDiscovery()
            discovery.update_system_network_entities(system)
        except Exception as e:
            logger.error(f"Error discovering network entities for {system.name}: {e}")

        os_display_name = system.os_display_name
        if os_display_name:
            if "windows" in os_display_name.lower():
                system.os = "Windows"
            elif "mac" in os_display_name.lower() or "darwin" in os_display_name.lower():
                system.os = "macOS"
            elif "linux" in os_display_name.lower():
                system.os = "Linux"

        if system.ip_addresses:
            system.ip_address = pick_assignable_ip(system.ip_addresses) or system.ip_address

        system.save()
        logger.info(
            f"Successfully extracted system info for {system.name}: "
            f"hostname={system.hostname}, os={system.os_display_name}, "
            f"ips={len(system.ip_addresses)}"
        )
    except Exception as e:
        logger.error(f"Failed to extract system info for {system.name}: {e}")


def _system_folder_path(system: System) -> str:
    return os.path.join(
        settings.MEDIA_ROOT,
        system.organization.folder_path,
        system.folder_path,
    )


def _size_bytes_at_worker_start(input_file: str, processed_file: ProcessedFile) -> int | None:
    """Source size at parse start: stat, else SystemAcquisition.size_bytes, else null."""
    try:
        return os.path.getsize(input_file)
    except OSError:
        pass
    job_id = getattr(processed_file, "acquisition_job_id", None)
    if not job_id:
        return None
    basename = os.path.basename(input_file.replace("\\", "/")).lower()
    for acquisition in SystemAcquisition.objects.filter(job_id=job_id):
        if not acquisition.size_bytes:
            continue
        candidates = [
            os.path.basename((acquisition.local_filename or "").replace("\\", "/")).lower(),
            os.path.basename((acquisition.local_path or "").replace("\\", "/")).lower(),
            os.path.basename((acquisition.remote_path or "").replace("\\", "/")).lower(),
        ]
        if basename in candidates:
            return int(acquisition.size_bytes)
    return None


def _mark_processed_file_terminal(processed_file: ProcessedFile) -> None:
    """Set completed_at and duration_ms when a parse leaves PARSING."""
    now = timezone.now()
    processed_file.completed_at = now
    if processed_file.started_at:
        processed_file.duration_ms = round((now - processed_file.started_at).total_seconds() * 1000)


def _reconcile_system_parsing_terminal_state(system_id: int) -> None:
    """Promote System to a terminal parse status when no parsers remain incomplete."""
    from .acquisition_parse_summary import reconcile_system_parsing_terminal_state

    reconcile_system_parsing_terminal_state(system_id)


ENQUEUE_PARSER_FAILURE_MESSAGE = "Failed to enqueue parser task (Celery broker unavailable)"


def _celery_dispatch_options(parser_name: str) -> dict:
    """Per-parser queue and time limits."""
    from processor.memory.constants import MEMORY_CELERY_QUEUE, MEMORY_PARSER_NAME

    if parser_name != MEMORY_PARSER_NAME:
        return {}
    return {
        "queue": MEMORY_CELERY_QUEUE,
        "soft_time_limit": settings.MEMORY_TASK_SOFT_TIME_LIMIT,
        "time_limit": settings.MEMORY_TASK_TIME_LIMIT,
    }


def _mark_processed_file_enqueue_failed(processed_file: ProcessedFile, exc: Exception) -> None:
    """Persist FAILED when Celery enqueue fails after a PENDING row was created."""
    from .acquisition_parse_summary import reconcile_system_parsing_terminal_state

    logger.error(
        "Failed to enqueue parser for ProcessedFile %s (%s): %s",
        processed_file.id,
        processed_file.file_path,
        exc,
    )
    processed_file.status = "FAILED"
    processed_file.error_message = ENQUEUE_PARSER_FAILURE_MESSAGE
    _mark_processed_file_terminal(processed_file)
    processed_file.save(
        update_fields=["status", "error_message", "completed_at", "duration_ms"],
    )
    reconcile_system_parsing_terminal_state(processed_file.system_id)


def _dispatch_parser_task(
    system: System,
    result: dict,
    *,
    raw_folder: str | None = None,
    registry_options: dict | None = None,
    acquisition_job: AcquisitionJob | None = None,
) -> str | None:
    """Create or reuse ProcessedFile and queue process_parser_task; return Celery task id."""
    if not result.get("file_type") or not result.get("parser_info"):
        return None

    file_path = result["full_path"]
    parser_info = result["parser_info"]
    parser_name = parser_info["parser"]
    if ProcessedFile.objects.filter(
        system=system,
        file_path=file_path,
        parser_name=parser_name,
        status="COMPLETED",
    ).exists():
        logger.info(
            "Skipping already completed parser %s for %s",
            parser_name,
            file_path,
        )
        return None

    logger.info(
        "Starting parser for %s with parser %s",
        file_path,
        parser_name,
    )

    existing = (
        ProcessedFile.objects.filter(
            system=system,
            file_path=file_path,
            parser_name=parser_name,
        )
        .exclude(status="COMPLETED")
        .order_by("-id")
        .first()
    )
    enqueue_at = timezone.now()
    routing = result.get("routing_decision") or {}
    routing_fields = {
        "routing_method": routing.get("method") or "",
        "routing_confidence": routing.get("confidence"),
        "detected_type": routing.get("detected_type") or "",
        "routing_decision": routing or None,
    }
    if existing:
        _lease_processed_file_for_parse(existing, enqueue_at=enqueue_at)
        update_fields = []
        if acquisition_job is not None:
            existing.acquisition_job = acquisition_job
            update_fields.append("acquisition_job")
        for key, value in routing_fields.items():
            if getattr(existing, key) != value:
                setattr(existing, key, value)
                update_fields.append(key)
        if update_fields:
            existing.save(update_fields=update_fields)
        processed_file = existing
    else:
        processed_file = ProcessedFile.objects.create(
            system=system,
            file_name=os.path.basename(file_path),
            file_path=file_path,
            file_type=result["scanner"],
            parser_name=parser_name,
            status="PENDING",
            started_at=enqueue_at,
            heartbeat_at=enqueue_at,
            parse_generation=1,
            parse_attempts=1,
            acquisition_job=acquisition_job,
            **routing_fields,
        )

    options = dict(registry_options or {})
    options["processed_file_id"] = processed_file.id
    options["parse_generation"] = processed_file.parse_generation
    if parser_name == "registry":
        options.setdefault("raw_folder", raw_folder)

    try:
        async_opts = _celery_dispatch_options(parser_name)
        task = process_parser_task.apply_async(
            args=[
                file_path,
                parser_name,
                parser_info.get("parser_params", ""),
                system.id,
                options or None,
            ],
            **async_opts,
        )
    except Exception as exc:
        _mark_processed_file_enqueue_failed(processed_file, exc)
        raise
    logger.info("Started parser task %s for %s", task.id, file_path)
    return task.id


def _get_processed_file_for_parser_task(
    system: System,
    input_file: str,
    parser_name: str,
    processed_file_id: int | None = None,
) -> ProcessedFile:
    """Return the ProcessedFile row this parser task should update."""
    if processed_file_id:
        return ProcessedFile.objects.get(id=processed_file_id, system=system)

    processed_file = (
        ProcessedFile.objects.filter(
            system=system,
            file_path=input_file,
            parser_name=parser_name,
        )
        .order_by("-id")
        .first()
    )
    if processed_file is None:
        raise ProcessedFile.DoesNotExist
    return processed_file


def _registry_options_for_retry(processed_file: ProcessedFile, system: System) -> dict:
    """Build registry_options for re-dispatching a ProcessedFile parse task."""
    from .registry_hive_grouping import HiveSource, classify_registry_path, hive_basename

    options: dict = {"processed_file_id": processed_file.id}
    if processed_file.parser_name != "registry":
        return options

    raw_folder = _get_system_raw_folder(system)
    hive_source = classify_registry_path(processed_file.file_path)
    options["raw_folder"] = raw_folder
    options["hive_source"] = hive_source.value
    if hive_source == HiveSource.PRIMARY:
        options["store_signatures"] = True
    else:
        basename = hive_basename(os.path.basename(processed_file.file_path))
        primary_pf = ProcessedFile.objects.filter(
            system=system,
            parser_name="registry",
            status__in=("COMPLETED", "FAILED", "PARSING", "PENDING"),
        ).order_by("-id")
        for candidate in primary_pf:
            if hive_basename(os.path.basename(candidate.file_path)) == basename:
                if classify_registry_path(candidate.file_path) == HiveSource.PRIMARY:
                    options["supplemental_processed_file_id"] = candidate.id
                    break
    return options


def _lease_processed_file_for_parse(processed_file: ProcessedFile, *, enqueue_at=None) -> None:
    """Bump generation/attempts and reset the row for a new Parse dispatch."""
    now = enqueue_at or timezone.now()
    processed_file.status = "PENDING"
    processed_file.error_message = None
    processed_file.error_class = ""
    processed_file.quarantined = False
    processed_file.quarantine_reason = ""
    processed_file.completed_at = None
    processed_file.started_at = now
    processed_file.heartbeat_at = now
    processed_file.duration_ms = None
    processed_file.records_processed = 0
    processed_file.failed_records = 0
    processed_file.parse_generation = (processed_file.parse_generation or 0) + 1
    processed_file.parse_attempts = (processed_file.parse_attempts or 0) + 1
    processed_file.save(
        update_fields=[
            "status",
            "error_message",
            "error_class",
            "quarantined",
            "quarantine_reason",
            "completed_at",
            "started_at",
            "heartbeat_at",
            "duration_ms",
            "records_processed",
            "failed_records",
            "parse_generation",
            "parse_attempts",
        ],
    )


def enqueue_parser_for_processed_file(processed_file: ProcessedFile) -> str:
    """Reset a ProcessedFile row and enqueue process_parser_task (clock starts in worker)."""
    system = processed_file.system
    options = _registry_options_for_retry(processed_file, system)
    _lease_processed_file_for_parse(processed_file)
    options["processed_file_id"] = processed_file.id
    options["parse_generation"] = processed_file.parse_generation
    try:
        async_opts = _celery_dispatch_options(processed_file.parser_name)
        task = process_parser_task.apply_async(
            args=[
                processed_file.file_path,
                processed_file.parser_name,
                "",
                system.id,
                options,
            ],
            **async_opts,
        )
    except Exception as exc:
        _mark_processed_file_enqueue_failed(processed_file, exc)
        raise
    return task.id


def _record_unsupported_evidence_files(
    system: System,
    raw_folder: str,
    discovered: list[dict],
    *,
    acquisition_job: AcquisitionJob | None = None,
) -> int:
    """
    Create UNSUPPORTED ProcessedFile rows for headers we recognize but cannot parse.

    Uses unsupported entries emitted by discovery (no second filesystem walk).
    """
    from .parse_file_status import ERROR_UNSUPPORTED, quarantine_fields

    created = 0
    for item in discovered:
        if not item.get("unsupported"):
            continue
        file_path = item.get("full_path") or ""
        if not file_path:
            continue
        if ProcessedFile.objects.filter(
            system=system,
            file_path=file_path,
            status="UNSUPPORTED",
        ).exists():
            continue
        decision = item.get("routing_decision") or {}
        detected = decision.get("detected_type") or item.get("file_type") or "unknown"
        reason = item.get("unsupported_reason") or (
            f"Detected {detected} but no parser is registered"
        )
        fields = quarantine_fields(
            status="UNSUPPORTED",
            error_class=ERROR_UNSUPPORTED,
            reason=reason,
        )
        ProcessedFile.objects.create(
            system=system,
            file_name=os.path.basename(file_path),
            file_path=file_path,
            file_type=detected,
            parser_name="",
            started_at=None,
            acquisition_job=acquisition_job,
            routing_method=decision.get("method") or "",
            routing_confidence=decision.get("confidence"),
            detected_type=detected if detected != "unknown" else "",
            routing_decision=decision or None,
            **fields,
        )
        created += 1
    if created:
        logger.info(
            "Recorded %s unsupported evidence file(s) for system %s (raw=%s)",
            created,
            system.id,
            raw_folder,
        )
    return created


def _scan_and_parse_raw_folder(
    system: System,
    raw_folder: str,
    *,
    file_id: int | None = None,
    discovered: list[dict] | None = None,
    acquisition_job: AcquisitionJob | None = None,
) -> dict:
    """Scan extracted files and dispatch parser tasks."""
    from .registry_hive_grouping import (
        HiveSource,
        classify_registry_path,
        partition_discoveries,
    )

    system.status = "Scanning Files"
    system.save(update_fields=["status"])

    from .identity_artifacts import lock_system_name_for_es

    lock_system_name_for_es(system)

    scanner_configs = find_scanner_configs()
    logger.info(f"Found {len(scanner_configs)} scanner configurations")

    if not scanner_configs:
        logger.error("No scanner configurations found!")
        system.status = "No Scanners Found"
        system.save(update_fields=["status"])
        label = f"file {file_id}" if file_id is not None else f"system {system.id}"
        return {
            "message": f"Extraction completed but no scanner configurations found for {label}",
            "parsing_tasks": [],
        }

    if discovered is not None:
        results = discovered
        logger.info(f"Using {len(results)} pre-discovered artifact(s) for {raw_folder}")
    else:
        results = discover_scannable_artifacts(raw_folder)
        logger.info(f"Scanner discovery found {len(results)} artifact(s) in {raw_folder}")

    _record_unsupported_evidence_files(system, raw_folder, results, acquisition_job=acquisition_job)

    if results:
        logger.info(f"Found {len(results)} files to parse")

        system.status = "Parsing Files"
        system.save(update_fields=["status"])

        non_registry, registry_groups = partition_discoveries(results)
        parsing_tasks: list[str] = []
        supplemental_jobs: list[dict] = []

        for result in non_registry:
            try:
                task_id = _dispatch_parser_task(
                    system,
                    result,
                    raw_folder=raw_folder,
                    acquisition_job=acquisition_job,
                )
                if task_id:
                    parsing_tasks.append(task_id)
            except Exception as e:
                logger.error(f"Error starting parser for {result.get('full_path')}: {e}")
                logger.error(traceback.format_exc())

        for group in registry_groups.values():
            try:
                if group.primary:
                    task_id = _dispatch_parser_task(
                        system,
                        group.primary,
                        raw_folder=raw_folder,
                        registry_options={
                            "hive_source": HiveSource.PRIMARY.value,
                            "store_signatures": True,
                        },
                        acquisition_job=acquisition_job,
                    )
                    if task_id:
                        parsing_tasks.append(task_id)
                    if group.backups:
                        supplemental_jobs.append(
                            {
                                "hive_name": group.hive_name,
                                "primary_path": group.primary["full_path"],
                                "backups": [
                                    {
                                        "full_path": item["full_path"],
                                        "hive_source": classify_registry_path(
                                            item.get("remote_path", "")
                                        ).value,
                                        "scanner": item.get("scanner"),
                                        "parser": item["parser_info"]["parser"],
                                        "parser_params": item["parser_info"].get(
                                            "parser_params", ""
                                        ),
                                    }
                                    for item in group.backups
                                ],
                            }
                        )
                elif group.backups:
                    backup = group.backups[0]
                    hive_source = classify_registry_path(backup.get("remote_path", "")).value
                    task_id = _dispatch_parser_task(
                        system,
                        backup,
                        raw_folder=raw_folder,
                        registry_options={"hive_source": hive_source},
                        acquisition_job=acquisition_job,
                    )
                    if task_id:
                        parsing_tasks.append(task_id)
            except Exception as e:
                logger.error(
                    "Error dispatching registry group %s: %s",
                    group.hive_name,
                    e,
                )
                logger.error(traceback.format_exc())

        for job in supplemental_jobs:
            primary_pf = (
                ProcessedFile.objects.filter(
                    system=system,
                    file_path=job["primary_path"],
                    parser_name="registry",
                )
                .order_by("-id")
                .first()
            )
            if primary_pf:
                for backup in job["backups"]:
                    file_path = backup["full_path"]
                    parser_name = backup.get("parser") or "registry"
                    if ProcessedFile.objects.filter(
                        system=system,
                        file_path=file_path,
                        parser_name=parser_name,
                        status="COMPLETED",
                    ).exists():
                        continue
                    existing_backup = (
                        ProcessedFile.objects.filter(
                            system=system,
                            file_path=file_path,
                            parser_name=parser_name,
                        )
                        .exclude(status="COMPLETED")
                        .order_by("-id")
                        .first()
                    )
                    if existing_backup is None:
                        ProcessedFile.objects.create(
                            system=system,
                            file_name=os.path.basename(file_path),
                            file_path=file_path,
                            file_type=backup.get("scanner") or "registry",
                            parser_name=parser_name,
                            status="PENDING",
                            started_at=None,
                            acquisition_job=acquisition_job,
                        )
                registry_supplemental_task.delay(
                    system.id,
                    primary_pf.id,
                    job["backups"],
                    raw_folder,
                )

        from .acquisition_parse_summary import (
            incomplete_parse_count_for_system,
            reconcile_system_parsing_terminal_state,
        )

        if parsing_tasks or supplemental_jobs:
            system.status = "Parsing in Progress"
            system.save(update_fields=["status"])
        elif incomplete_parse_count_for_system(system.id) == 0:
            reconcile_system_parsing_terminal_state(system.id)
        else:
            system.status = "Parsing in Progress"
            system.save(update_fields=["status"])

        label = f"file {file_id}" if file_id is not None else f"system {system.id}"
        return {
            "message": f"Extraction and processing started for {label}",
            "parsing_tasks": parsing_tasks,
            "files_matched": len(results),
            "registry_supplemental_jobs": len(supplemental_jobs),
        }

    logger.warning("No files matched any scanner configurations")
    system.status = "No Files Matched"
    system.save(update_fields=["status"])
    label = f"file {file_id}" if file_id is not None else f"system {system.id}"
    return {
        "message": f"No files matched scanners for {label}",
        "parsing_tasks": [],
        "files_matched": 0,
    }


@shared_task(
    bind=True,
    acks_late=True,
    max_retries=3,
    default_retry_delay=30,
    queue="ingest",
)
def ingest_from_cloud_task(self, compressed_file_id: int, defer_parsing: bool = False):
    """Download canonical object from storage, extract on scratch, then parse or defer."""
    import errno

    from django.conf import settings as django_settings

    from .offline_ingest import (
        PHASE_PREPARING_ARCHIVE,
        PHASE_READING_HOST_DETAILS,
        PHASE_READY,
        PHASE_UNZIPPING,
        clear_ingest_worker_attempts,
        fail_cloud_ingest,
        mark_ingest_queued,
        record_ingest_worker_attempt,
        release_unzip_lock,
        set_ingest_progress,
        wait_for_unzip_lock,
    )
    from .storage_backends.key_policy import assert_object_key_for_system
    from .storage_backends.resolver import resolve_storage_for_organization
    from .storage_backends.scratch import (
        assert_ingest_scratch_capacity,
        cleanup_scratch_dir,
        scratch_archive_path,
        scratch_job_dir,
        scratch_raw_folder,
    )
    from .storage_backends.upload import download_resolved_object
    from .utils import extract_files

    compressed_file = CompressedFile.objects.select_related(
        "system", "system__organization", "organization"
    ).get(id=compressed_file_id)
    system = compressed_file.system
    org = system.organization

    if not compressed_file.cloud_object_key:
        raise ValueError(f"CompressedFile {compressed_file_id} has no cloud_object_key")

    assert_object_key_for_system(org, system, compressed_file.cloud_object_key)
    resolved = resolve_storage_for_organization(org)

    job_dir = scratch_job_dir(compressed_file_id)
    archive_path = scratch_archive_path(job_dir)
    raw_folder = scratch_raw_folder(job_dir) if defer_parsing else _get_system_raw_folder(system)
    lock_held = False

    max_attempts = int(getattr(django_settings, "INGEST_MAX_WORKER_ATTEMPTS", 5))
    attempt = record_ingest_worker_attempt(compressed_file_id)
    if attempt > max_attempts:
        worker_lost_exc = RuntimeError(
            "Ingest workers restarted repeatedly while processing this archive. "
            "Check worker memory and scratch disk."
        )
        fail_cloud_ingest(system, compressed_file, worker_lost_exc)
        raise worker_lost_exc

    try:
        assert_ingest_scratch_capacity(compressed_file.size_bytes)
        logger.info("Downloading %s for ingest job %s", compressed_file.cloud_object_key, job_dir)
        if defer_parsing:
            mark_ingest_queued(system)
        else:
            system.status = "Pending"
            system.save(update_fields=["status"])

        wait_for_unzip_lock(system, mark_queued=defer_parsing)
        lock_held = True

        def on_download(done: int, total: int) -> None:
            if defer_parsing:
                set_ingest_progress(
                    system,
                    phase=PHASE_PREPARING_ARCHIVE,
                    bytes_done=done,
                    bytes_total=total or compressed_file.size_bytes or 0,
                )

        if defer_parsing:
            set_ingest_progress(
                system,
                phase=PHASE_PREPARING_ARCHIVE,
                bytes_done=0,
                bytes_total=compressed_file.size_bytes or 0,
            )

        digests = download_resolved_object(
            resolved,
            compressed_file.cloud_object_key,
            archive_path,
            on_progress=on_download if defer_parsing else None,
        )

        if compressed_file.size_bytes and digests.size_bytes != compressed_file.size_bytes:
            raise ValueError("Downloaded object size does not match recorded size_bytes")

        expected_sha = (compressed_file.sha256 or "").strip().lower()
        if expected_sha and digests.sha256_hex != expected_sha:
            raise ValueError("Downloaded object checksum does not match recorded sha256")

        compressed_file.md5 = digests.md5_hex
        if not expected_sha:
            compressed_file.sha256 = digests.sha256_hex
            compressed_file.save(update_fields=["md5", "sha256"])
        else:
            compressed_file.save(update_fields=["md5"])

        # Disk image path (#512): extracting_image before scanner_discovery.
        from pathlib import Path as _Path

        from processor.disk_images.ingest import (
            DiskImageIngestError,
            run_extracting_image_phase,
            should_attempt_disk_image_ingest,
        )
        from processor.veeam_backups.ingest import (
            VeeamIngestError,
            fail_vbk_in_package,
            refuse_vbk_inside_package,
            run_veeam_extracting_image_phase,
            should_attempt_veeam_ingest,
        )

        archive_path_obj = _Path(archive_path)
        if refuse_vbk_inside_package(archive_path_obj):
            if lock_held:
                release_unzip_lock(system.id)
                lock_held = False
            fail_vbk_in_package(system=system, compressed_file=compressed_file)
        if should_attempt_veeam_ingest(archive_path_obj):
            if lock_held:
                release_unzip_lock(system.id)
                lock_held = False
            try:
                veeam_result = run_veeam_extracting_image_phase(
                    system=system,
                    compressed_file=compressed_file,
                    archive_path=archive_path_obj,
                    scratch_root=_Path(job_dir),
                    raw_folder=_Path(raw_folder),
                    defer_parsing=defer_parsing,
                )
            except VeeamIngestError:
                raise
            if veeam_result.get("handled"):
                clear_ingest_worker_attempts(compressed_file_id)
                return {
                    "message": (
                        f"Veeam backup extraction complete for system {system.id}; "
                        f"enqueued {len(veeam_result.get('parsing_tasks') or [])} MFT parse(s)"
                    ),
                    "status": system.status,
                    "veeam_backup": True,
                    **{k: v for k, v in veeam_result.items() if k != "handled"},
                }
        if should_attempt_disk_image_ingest(archive_path_obj):
            # Image extract uses its own per-System lock; release unzip lock first.
            if lock_held:
                release_unzip_lock(system.id)
                lock_held = False
            try:
                image_result = run_extracting_image_phase(
                    system=system,
                    compressed_file=compressed_file,
                    archive_path=archive_path_obj,
                    scratch_root=_Path(job_dir),
                    raw_folder=_Path(raw_folder),
                    defer_parsing=defer_parsing,
                )
            except DiskImageIngestError:
                raise
            if image_result.get("handled"):
                clear_ingest_worker_attempts(compressed_file_id)
                return {
                    "message": (
                        f"Disk image extraction complete for system {system.id}; "
                        f"enqueued {len(image_result.get('parsing_tasks') or [])} MFT parse(s)"
                    ),
                    "status": system.status,
                    "disk_image": True,
                    **{k: v for k, v in image_result.items() if k != "handled"},
                }
            # Not a dedicated disk-image package — continue with Collection unzip.
            wait_for_unzip_lock(system, mark_queued=defer_parsing)
            lock_held = True

        def on_unzip(done: int, total: int) -> None:
            if defer_parsing:
                set_ingest_progress(
                    system,
                    phase=PHASE_UNZIPPING,
                    bytes_done=done,
                    bytes_total=total,
                )

        raw_folder = extract_files(
            compressed_file,
            system=None,
            archive_path=archive_path,
            raw_folder=raw_folder,
            progress_start=0,
            progress_end=80,
            on_progress=on_unzip if defer_parsing else None,
        )

        if defer_parsing:
            set_ingest_progress(system, phase=PHASE_READING_HOST_DETAILS)
            _extract_system_info_from_raw(system, raw_folder)
            set_ingest_progress(
                system,
                phase=PHASE_READY,
                status=SYSTEM_STATUS_AWAITING_CONFIRMATION,
            )
            clear_ingest_worker_attempts(compressed_file_id)
            return {
                "message": f"Cloud extraction complete; awaiting confirmation for system {system.id}",
                "status": system.status,
            }

        _extract_system_info_from_raw(system, raw_folder)
        system.status = "System Info Ready"
        system.save(update_fields=["status"])

        from .acquisition_job_service import create_offline_acquisition_for_upload

        job = create_offline_acquisition_for_upload(system, compressed_file=compressed_file)

        clear_ingest_worker_attempts(compressed_file_id)
        return _scan_and_parse_raw_folder(
            system,
            raw_folder,
            file_id=compressed_file_id,
            acquisition_job=job,
        )

    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            logger.error("Ingest scratch full for file %s: %s", compressed_file_id, exc)
            fail_cloud_ingest(system, compressed_file, exc)
            raise
        logger.warning("Transient ingest OSError for file %s: %s", compressed_file_id, exc)
        raise self.retry(exc=exc)
    except (ConnectionError, TimeoutError) as exc:
        logger.warning("Transient ingest error for file %s: %s", compressed_file_id, exc)
        raise self.retry(exc=exc)
    except Exception as e:
        from processor.disk_images.ingest import DiskImageIngestError
        from processor.veeam_backups.ingest import VeeamIngestError

        if isinstance(e, (DiskImageIngestError, VeeamIngestError)):
            # Specific error_code already recorded on System.ingest_progress.
            logger.error("Veeam/disk image ingest failed for file %s: %s", compressed_file_id, e)
            raise
        logger.error(f"Error in ingest_from_cloud_task: {e}")
        logger.error(traceback.format_exc())
        fail_cloud_ingest(system, compressed_file, e)
        raise
    finally:
        if lock_held:
            release_unzip_lock(system.id)
        cleanup_scratch_dir(job_dir)


@shared_task
def refresh_all_org_storage_usage():
    """Periodic reconcile of storage_used_bytes from object storage listings."""
    from .models import Organization
    from .storage_backends.resolver import (
        StorageNotConfiguredError,
        resolve_storage_for_organization,
    )
    from .storage_backends.upload import refresh_org_storage_used_bytes

    for org in Organization.objects.all().iterator():
        try:
            resolve_storage_for_organization(org)
            refresh_org_storage_used_bytes(org)
        except StorageNotConfiguredError:
            continue
        except Exception as exc:
            logger.warning("Storage usage refresh failed for org %s: %s", org.id, exc)


@shared_task(queue="ingest")
def extract_and_enrich_system_task(file_id):
    """Unzip offline evidence and extract system metadata; defer scan/parse for wizard confirm."""
    compressed_file = CompressedFile.objects.get(id=file_id)
    system = compressed_file.system

    try:
        logger.info(f"Starting deferred extraction for file {file_id}")
        system.status = "Extracting"
        system.processing_progress = 0
        system.save(update_fields=["status", "processing_progress"])

        raw_folder = extract_files(
            compressed_file,
            system=system,
            progress_start=0,
            progress_end=80,
        )
        logger.info(f"Extraction completed for file {file_id}, path: {raw_folder}")

        system.processing_progress = 85
        system.save(update_fields=["processing_progress"])
        _extract_system_info_from_raw(system, raw_folder)

        system.status = SYSTEM_STATUS_AWAITING_CONFIRMATION
        system.processing_progress = 100
        system.save(update_fields=["status", "processing_progress"])

        return {
            "message": f"Extraction complete; awaiting confirmation for system {system.id}",
            "status": system.status,
        }
    except Exception as e:
        from .offline_ingest import PHASE_FAILED, format_ingest_error, set_ingest_progress

        logger.error(f"Error in extract_and_enrich_system_task: {str(e)}")
        logger.error(traceback.format_exc())
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        error_code, error_message = format_ingest_error(e)
        set_ingest_progress(
            system,
            phase=PHASE_FAILED,
            status="Extraction Failed",
            error_code=error_code,
            error_message=error_message,
        )
        raise


@shared_task
def scan_and_parse_system_task(system_id, acquisition_job_id=None):
    """Scan raw folder and dispatch parsers (after offline wizard confirmation)."""
    system = System.objects.select_related("organization").get(id=system_id)
    raw_folder = _get_system_raw_folder(system)

    if not os.path.isdir(raw_folder):
        system.status = "Extraction Failed"
        system.save(update_fields=["status"])
        raise FileNotFoundError(f"Raw folder not found: {raw_folder}")

    acquisition_job = None
    if acquisition_job_id:
        acquisition_job = AcquisitionJob.objects.filter(
            id=acquisition_job_id, system_id=system_id
        ).first()

    try:
        return _scan_and_parse_raw_folder(system, raw_folder, acquisition_job=acquisition_job)
    except Exception as e:
        logger.error(f"Error in scan_and_parse_system_task for system {system_id}: {e}")
        logger.error(traceback.format_exc())
        system.status = "Extraction Failed"
        system.save(update_fields=["status"])
        raise


@shared_task(bind=True, queue="ingest")
def finalize_offline_evidence_task(
    self,
    system_id: int,
    job_id: int,
    *,
    upload_filename: str = "",
    initiated_by_id: int | None = None,
):
    """Discover artifacts, finalize acquisition job, cloud upload, and start parsing."""
    from django.contrib.auth import get_user_model

    from .acquisition_job_service import populate_offline_acquisition_after_discovery
    from .scanner_discovery import discover_scannable_artifacts

    User = get_user_model()
    initiated_by = None
    if initiated_by_id:
        initiated_by = User.objects.filter(id=initiated_by_id).first()

    system = System.objects.select_related("organization").get(id=system_id)
    job = AcquisitionJob.objects.get(id=job_id, system_id=system_id)
    latest_compressed = (
        CompressedFile.objects.filter(system=system).order_by("-uploaded_at").first()
    )

    raw_folder = _get_system_raw_folder(system)
    job_dir = None

    if latest_compressed and latest_compressed.cloud_object_key:
        from .offline_ingest import release_unzip_lock, wait_for_unzip_lock
        from .storage_backends.key_policy import assert_object_key_for_system
        from .storage_backends.resolver import resolve_storage_for_organization
        from .storage_backends.scratch import (
            cleanup_scratch_dir,
            scratch_archive_path,
            scratch_job_dir,
        )
        from .storage_backends.upload import download_resolved_object
        from .utils import extract_files

        org = system.organization
        assert_object_key_for_system(org, system, latest_compressed.cloud_object_key)
        resolved = resolve_storage_for_organization(org)
        job_dir = scratch_job_dir(f"finalize-{job_id}")
        archive_path = scratch_archive_path(job_dir)
        raw_folder = _get_system_raw_folder(system)
        wait_for_unzip_lock(system)
        try:
            digests = download_resolved_object(
                resolved,
                latest_compressed.cloud_object_key,
                archive_path,
            )
            if latest_compressed.size_bytes and digests.size_bytes != latest_compressed.size_bytes:
                raise ValueError("Downloaded object size does not match recorded size_bytes")
            expected_sha = (latest_compressed.sha256 or "").strip().lower()
            if expected_sha and digests.sha256_hex != expected_sha:
                raise ValueError("Downloaded object checksum does not match recorded sha256")
            latest_compressed.md5 = digests.md5_hex
            if not expected_sha:
                latest_compressed.sha256 = digests.sha256_hex
                latest_compressed.save(update_fields=["md5", "sha256"])
            else:
                latest_compressed.save(update_fields=["md5"])
            extract_files(
                latest_compressed,
                archive_path=archive_path,
                raw_folder=raw_folder,
            )
        finally:
            release_unzip_lock(system.id)
    elif not os.path.isdir(raw_folder):
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = f"Raw folder not found: {raw_folder}"
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        system.status = "Extraction Failed"
        system.save(update_fields=["status"])
        raise FileNotFoundError(job.error)

    try:
        discovered = discover_scannable_artifacts(raw_folder)
        label = upload_filename.strip()
        if not label and latest_compressed:
            if latest_compressed.file and latest_compressed.file.name:
                label = os.path.basename(latest_compressed.file.name)
            elif latest_compressed.cloud_object_key:
                label = os.path.basename(latest_compressed.cloud_object_key)
        if label and not (job.summary or {}).get("upload_filename"):
            summary = dict(job.summary or {})
            summary["upload_filename"] = label
            job.summary = summary
            job.save(update_fields=["summary"])

        populate_offline_acquisition_after_discovery(
            job,
            system,
            discovered,
            compressed_file=latest_compressed,
            initiated_by=initiated_by,
        )

        return _scan_and_parse_raw_folder(
            system, raw_folder, discovered=discovered, acquisition_job=job
        )
    except Exception as e:
        logger.error(f"Error in finalize_offline_evidence_task for system {system_id}: {e}")
        logger.error(traceback.format_exc())
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = str(e)
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        system.status = "Extraction Failed"
        system.save(update_fields=["status"])
        raise
    finally:
        if job_dir:
            from .storage_backends.scratch import cleanup_scratch_dir

            cleanup_scratch_dir(job_dir)


@shared_task(name="processor.views.extract_files")
def extract_uploaded_zip(file_id):
    """Unzip one uploaded evidence archive into that system's raw folder.

    The legacy upload pages call this directly, so the unzip runs in that
    request. The Celery name stays ``processor.views.extract_files``. This is
    not the ingest-queue pipeline; that task is ``extract_files_task``.
    """
    compressed_file = CompressedFile.objects.get(id=file_id)
    system = compressed_file.system
    file_path = compressed_file.file.path

    # Create 'raw' folder if it doesn't exist
    raw_folder = os.path.join(
        settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path, "raw"
    )
    os.makedirs(raw_folder, exist_ok=True)

    try:
        from .utils import safe_extract_zip_archive

        with zipfile.ZipFile(file_path, "r") as zip_ref:
            total_files = len(zip_ref.namelist())
            safe_extract_zip_archive(zip_ref, raw_folder)
            system.processing_progress = 100
            system.save()

        compressed_file.status = "Extracted"
        compressed_file.extracted_file_count = total_files
        compressed_file.save()

        system.status = "Ready for Analysis"
        system.processing_progress = 100
        system.save()
    except Exception as e:
        compressed_file.status = "Failed"
        compressed_file.save()
        system.status = "Extraction Failed"
        system.save()
        raise e


@shared_task(queue="ingest")
def extract_files_task(file_id):
    compressed_file = CompressedFile.objects.get(id=file_id)
    system = compressed_file.system

    try:
        logger.info(f"Starting extraction for file {file_id}")
        raw_folder = extract_files(compressed_file)
        logger.info(f"Extraction completed for file {file_id}, path: {raw_folder}")

        _extract_system_info_from_raw(system, raw_folder)

        system.status = "System Info Ready"
        system.save(update_fields=["status"])

        from .acquisition_job_service import create_offline_acquisition_for_upload

        job = create_offline_acquisition_for_upload(system, compressed_file=compressed_file)

        return _scan_and_parse_raw_folder(system, raw_folder, file_id=file_id, acquisition_job=job)

    except Exception as e:
        logger.error(f"Error in extract_files_task: {str(e)}")
        logger.error(traceback.format_exc())
        compressed_file.status = "Failed"
        compressed_file.save(update_fields=["status"])
        system.status = "Extraction Failed"
        system.save(update_fields=["status"])
        raise


@shared_task
def enrich_console_history_timestamps_task(case_name: str, system_name: str) -> dict:
    """Backfill console history last-command timestamps from MFT after parallel parse races."""
    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.parsers.PowerShell.ConsoleHistory.console_history import (
        enrich_console_history_timestamps,
    )

    es = elasticsearch_client_from_settings()
    updated = enrich_console_history_timestamps(es, case_name, system_name)
    return {"updated": updated}


@shared_task
def enrich_usn_full_paths_task(case_name: str, system_name: str, system_id: int) -> dict:
    """Join USN parent refs to indexed MFT paths after USN and/or MFT parse success (#554)."""
    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.parsers.usnjrnl.path_enrichment import run_usn_path_enrichment_for_system

    system = System.objects.select_related("organization").get(pk=system_id)
    es = elasticsearch_client_from_settings()
    return run_usn_path_enrichment_for_system(es, system)


def _enqueue_usn_path_enrichment(system: System) -> None:
    from .identity_artifacts import get_system_name_for_es

    enrich_usn_full_paths_task.delay(
        system.organization.folder_path,
        get_system_name_for_es(system),
        system.id,
    )


def _identity_sync_pending_key(organization_id: int) -> str:
    return f"identity_sync:pending:{organization_id}"


@shared_task(
    soft_time_limit=15 * 60,
    time_limit=16 * 60,
)
def sync_organization_identities_task(organization_id: int) -> dict:
    """Sync OrganizationIdentity rows for an organization from Elasticsearch."""
    from .identity_artifacts import sync_organization_identities
    from .models import Organization

    cache.delete(_identity_sync_pending_key(organization_id))
    org = Organization.objects.get(pk=organization_id)
    return sync_organization_identities(org)


def _enqueue_org_identity_sync(organization_id: int, *, debounce_seconds: int = 15) -> bool:
    """Debounce and enqueue one org-level identity sync task."""
    pending_key = _identity_sync_pending_key(organization_id)
    if not cache.add(pending_key, "1", timeout=debounce_seconds):
        return False
    try:
        sync_organization_identities_task.delay(organization_id)
        return True
    except Exception as exc:
        cache.delete(pending_key)
        logger.warning(
            "Failed to enqueue identity sync for org=%s: %s",
            organization_id,
            exc,
        )
        return False


def _host_process_sync_pending_key(system_id: int) -> str:
    return f"host_process_sync:pending:{system_id}"


@shared_task(
    soft_time_limit=10 * 60,
    time_limit=11 * 60,
)
def sync_host_processes_task(system_id: int) -> dict:
    """Sync rolled-up HostProcess rows for a system from Elasticsearch."""
    from .host_processes import sync_host_processes
    from .models import System

    cache.delete(_host_process_sync_pending_key(system_id))
    system = System.objects.select_related("organization").get(pk=system_id)
    return sync_host_processes(system)


def _enqueue_host_process_sync(system_id: int, *, debounce_seconds: int = 15) -> bool:
    """Debounce and enqueue one per-host process inventory sync task."""
    pending_key = _host_process_sync_pending_key(system_id)
    if not cache.add(pending_key, "1", timeout=debounce_seconds):
        return False
    try:
        sync_host_processes_task.delay(system_id)
        return True
    except Exception as exc:
        cache.delete(pending_key)
        logger.warning(
            "Failed to enqueue host process sync for system=%s: %s",
            system_id,
            exc,
        )
        return False


@shared_task(
    bind=True,
    autoretry_for=TRANSIENT_PARSER_EXCEPTIONS,
    max_retries=3,
    retry_backoff=True,
    retry_backoff_max=300,
    reject_on_worker_lost=False,
    # GB-scale MFT/EVTX dumps exceed the 25/30 minute global defaults.
    soft_time_limit=2 * 60 * 60,
    time_limit=2 * 60 * 60 + 120,
)
def process_parser_task(
    self,
    input_file: str,
    parser_name: str,
    parser_params: str,
    system_id: int,
    registry_options: dict | None = None,
):
    """Celery task for parser processing"""
    logger.info(f"Starting parser task for {input_file} with parser {parser_name}")
    try:
        # Get the system from the database
        try:
            system = System.objects.select_related("organization").get(id=system_id)
            system_folder = os.path.join(
                settings.MEDIA_ROOT, system.organization.folder_path, system.folder_path
            )
        except System.DoesNotExist:
            logger.error(f"System not found with ID: {system_id}")
            raise

        options = registry_options or {}

        # Get the ProcessedFile row created for this task. Older queued tasks may
        # not include the id, so fall back to the latest matching row without
        # assuming (system, file_path, parser_name) is unique.
        try:
            processed_file_id = options.get("processed_file_id")
            processed_file = _get_processed_file_for_parser_task(
                system,
                input_file,
                parser_name,
                processed_file_id,
            )
            logger.info(f"Found existing ProcessedFile record with ID {processed_file.id}")
        except ProcessedFile.DoesNotExist:
            logger.error(
                f"ProcessedFile record not found for {input_file} with parser {parser_name}"
            )
            raise

        from .acquisition_parse_summary import TERMINAL_PARSE_STATUSES

        if processed_file.status in TERMINAL_PARSE_STATUSES or processed_file.quarantined:
            logger.info(
                "Skipping terminal/quarantined ProcessedFile %s (status=%s, quarantined=%s) for %s",
                processed_file.id,
                processed_file.status,
                processed_file.quarantined,
                input_file,
            )
            return {
                "success": True,
                "output_file": None,
                "parsed_data": {
                    "total_records": processed_file.records_processed,
                    "failed_records": processed_file.failed_records,
                    "skipped": True,
                },
                "error": None,
            }

        task_generation = options.get("parse_generation")
        if (
            task_generation is not None
            and processed_file.parse_generation
            and int(task_generation) != processed_file.parse_generation
        ):
            logger.info(
                "Skipping superseded Parse processed_file_id=%s task_generation=%s current=%s",
                processed_file.id,
                task_generation,
                processed_file.parse_generation,
            )
            return {
                "success": True,
                "output_file": None,
                "parsed_data": {
                    "total_records": processed_file.records_processed,
                    "failed_records": processed_file.failed_records,
                    "skipped": True,
                },
                "error": None,
            }

        lease_generation = processed_file.parse_generation
        retries = getattr(getattr(self, "request", None), "retries", 0) or 0
        claim_statuses = (
            ("PENDING",)
            if (retries == 0 and task_generation is not None)
            else ("PENDING", "PARSING")
        )
        now = timezone.now()
        size_bytes = _size_bytes_at_worker_start(input_file, processed_file)
        claimed = ProcessedFile.objects.filter(
            pk=processed_file.id,
            status__in=claim_statuses,
            parse_generation=lease_generation,
        ).update(
            status="PARSING",
            started_at=now,
            heartbeat_at=now,
            completed_at=None,
            error_message=None,
            size_bytes=size_bytes,
        )
        if not claimed:
            logger.info(
                "Skipping already claimed Parse processed_file_id=%s generation=%s",
                processed_file.id,
                lease_generation,
            )
            return {
                "success": True,
                "output_file": None,
                "parsed_data": {
                    "total_records": processed_file.records_processed,
                    "failed_records": processed_file.failed_records,
                    "skipped": True,
                },
                "error": None,
            }

        processed_file.status = "PARSING"
        processed_file.started_at = now
        processed_file.heartbeat_at = now
        processed_file.completed_at = None
        processed_file.error_message = None
        processed_file.size_bytes = size_bytes

        heartbeat_stop = threading.Event()

        def _heartbeat_loop():
            from django.db import close_old_connections

            while not heartbeat_stop.wait(30):
                close_old_connections()
                touched = ProcessedFile.objects.filter(
                    pk=processed_file.id,
                    parse_generation=lease_generation,
                ).update(heartbeat_at=timezone.now())
                if not touched:
                    return

        heartbeat_thread = threading.Thread(
            target=_heartbeat_loop,
            name=f"parse-heartbeat-{processed_file.id}",
            daemon=True,
        )
        heartbeat_thread.start()

        def _parse_progress(records: int) -> None:
            ProcessedFile.objects.filter(
                pk=processed_file.id,
                parse_generation=lease_generation,
            ).update(records_processed=records, heartbeat_at=timezone.now())

        try:
            # Import the parser module dynamically to avoid circular imports
            if parser_name.endswith(".py"):
                parser_name = parser_name[:-3]

            from .parser_registry import resolve_parser

            module_path, parser_class_name = resolve_parser(parser_name)

            logger.info(f"Importing {module_path}.{parser_class_name}")

            # Import the module and get the parser class
            module = importlib.import_module(module_path)
            parser_class = getattr(module, parser_class_name)

            from .identity_artifacts import get_case_name_for_es, lock_system_name_for_es
            from .parsers.path_context import override_case_system_context

            es_case_name = get_case_name_for_es(system.organization)
            es_system_name = lock_system_name_for_es(system)

            # Initialize parser and run it
            parser = parser_class()
            with override_case_system_context(
                case_name=es_case_name,
                system_name=es_system_name,
            ):
                if parser_name in ("mft", "mft2es", "evtx", "iis", "iis2es"):
                    result = parser.parse(
                        Path(input_file),
                        Path(system_folder),
                        progress=_parse_progress,
                    )
                elif parser_name == "registry":
                    parse_kwargs = {
                        "hive_source": options.get("hive_source", "primary"),
                        "raw_folder": options.get("raw_folder"),
                    }
                    supplemental_pf_id = options.get("supplemental_processed_file_id")
                    if supplemental_pf_id:
                        from .registry_signatures import load_signatures

                        parse_kwargs["supplemental_signatures"] = load_signatures(
                            system_folder,
                            supplemental_pf_id,
                        )
                    result = parser.parse(
                        Path(input_file),
                        Path(system_folder),
                        **parse_kwargs,
                    )
                    if options.get("store_signatures") and result.success:
                        from .registry_signatures import save_signature_tuples

                        signatures = (result.parsed_data or {}).get("record_signatures") or []
                        if signatures:
                            save_signature_tuples(
                                system_folder,
                                processed_file.id,
                                signatures,
                            )
                elif parser_name == "memory2es":

                    def heartbeat_cb() -> int:
                        return ProcessedFile.objects.filter(
                            pk=processed_file.id,
                            parse_generation=lease_generation,
                        ).update(heartbeat_at=timezone.now())

                    result = parser.parse(
                        Path(input_file),
                        Path(system_folder),
                        heartbeat=heartbeat_cb,
                        memory_subprocess=True,
                        memory_timeout_seconds=settings.MEMORY_TASK_SOFT_TIME_LIMIT,
                        memory_rlimit_kb=settings.MEMORY_SUBPROCESS_RLIMIT_KB or None,
                        processed_file_id=processed_file.id,
                    )
                else:
                    result = parser.parse(Path(input_file), Path(system_folder))

            if result.success:
                from .parse_file_status import (
                    ERROR_UNSUPPORTED,
                    STATUS_UNSUPPORTED,
                    quarantine_fields,
                    resolve_success_status,
                )

                # Get record count from parsed_data
                if isinstance(result.parsed_data, dict):
                    processed_file.records_processed = result.parsed_data.get(
                        "total_records",
                        result.parsed_data.get("records_emitted", 0),
                    )
                    processed_file.failed_records = result.parsed_data.get("failed_records", 0)
                    logger.info(
                        f"Processed {processed_file.records_processed} records, Failed: {processed_file.failed_records}"
                    )
                else:
                    logger.warning(f"Unexpected parsed_data format: {type(result.parsed_data)}")
                    processed_file.records_processed = 0
                    processed_file.failed_records = 0

                parse_status = (
                    result.parsed_data.get("parse_status")
                    if isinstance(result.parsed_data, dict)
                    else None
                )
                if parse_status == STATUS_UNSUPPORTED:
                    reason = (
                        (result.parsed_data or {}).get("unsupported_reason")
                        if isinstance(result.parsed_data, dict)
                        else None
                    ) or "unsupported format"
                    for key, value in quarantine_fields(
                        status=STATUS_UNSUPPORTED,
                        error_class=ERROR_UNSUPPORTED,
                        reason=reason,
                    ).items():
                        setattr(processed_file, key, value)
                    processed_file.records_processed = 0
                    processed_file.failed_records = 0
                else:
                    processed_file.status = resolve_success_status(
                        records_processed=processed_file.records_processed,
                        failed_records=processed_file.failed_records,
                    )
                    if processed_file.status == "PARTIAL":
                        processed_file.error_class = "parse"
                        processed_file.quarantined = True
                        processed_file.quarantine_reason = (
                            f"Partial parse: {processed_file.failed_records} record(s) failed"
                        )
                        processed_file.error_message = processed_file.quarantine_reason
                    else:
                        processed_file.error_class = ""
                        processed_file.quarantined = False
                        processed_file.quarantine_reason = ""

                if parser_name in ("mft", "mft2es", "usn"):
                    _enqueue_usn_path_enrichment(system)

                if parser_name in ("mft", "mft2es"):
                    enrich_console_history_timestamps_task.delay(
                        system.organization.folder_path,
                        es_system_name,
                    )
                    if system.organization.filevault_enabled:
                        from .filevault_tasks import filevault_extract_mft_resident_task

                        filevault_extract_mft_resident_task.delay(
                            system.organization_id,
                            system.id,
                            mft_path=input_file,
                        )

                if parser_name == "evtx":
                    from processor.parsers.detection.autorun import enqueue_detection_autorun
                    from processor.parsers.detection.evtx_autorun_gate import (
                        is_high_signal_evtx_path,
                        is_sysmon_evtx_path,
                    )

                    file_path = processed_file.file_path or input_file
                    if is_high_signal_evtx_path(file_path):
                        enqueue_detection_autorun(
                            organization_id=system.organization_id,
                            system_id=system.id,
                            processed_file_id=processed_file.id,
                            include_sysmon=is_sysmon_evtx_path(file_path),
                        )
                        if system.organization.filevault_enabled:
                            from .filevault_tasks import filevault_recover_4104_task

                            filevault_recover_4104_task.delay(system.id)
                    else:
                        logger.info(
                            "Skipping detection autorun for low-signal EVTX path=%s",
                            file_path,
                        )
                else:
                    from processor.parsers.detection.non_evtx_autorun import (
                        parser_name_triggers_non_evtx_detection_autorun,
                        schedule_non_evtx_detection_autorun,
                    )

                    if parser_name_triggers_non_evtx_detection_autorun(parser_name):
                        try:
                            schedule_non_evtx_detection_autorun(
                                organization_id=system.organization_id,
                                system_id=system.id,
                                processed_file_id=processed_file.id,
                            )
                        except Exception:
                            logger.exception(
                                "Failed to schedule non-EVTX detection autorun "
                                "org=%s system=%s parser=%s",
                                system.organization_id,
                                system.id,
                                parser_name,
                            )
            else:
                from .parse_file_status import ERROR_PARSE, ERROR_TIMEOUT, quarantine_fields

                reason = _parser_result_error(result) or "Parser returned unsuccessful result"
                parsed_meta = result.parsed_data if isinstance(result.parsed_data, dict) else {}
                category = (parsed_meta.get("memory_category") or "").lower()
                error_class = ERROR_PARSE
                if category == "timeout":
                    error_class = ERROR_TIMEOUT
                elif category in {"unsupported", "symbols"}:
                    error_class = ERROR_PARSE
                elif category == "oom":
                    error_class = "oom"
                retryable = bool(parsed_meta.get("retryable"))
                if parser_name == "memory2es" and category in {
                    "oom",
                    "timeout",
                    "unsupported",
                    "symbols",
                }:
                    retryable = False
                fields = quarantine_fields(
                    status="FAILED",
                    error_class=error_class,
                    reason=reason,
                )
                if parser_name == "memory2es" and retryable:
                    fields["quarantined"] = False
                    fields["quarantine_reason"] = ""
                for key, value in fields.items():
                    setattr(processed_file, key, value)
                logger.error(f"Parser failed: {processed_file.error_message}")

            # Convert ParserResult to dictionary
            result_dict = asdict(result) if result else None

            # Calculate progress based on completed files
            total_files = ProcessedFile.objects.filter(system=system).count()
            completed_files = ProcessedFile.objects.filter(
                system=system, status__in=("COMPLETED", "PARTIAL", "FAILED", "UNSUPPORTED")
            ).count()

            # Calculate progress as a simple percentage of completed files
            progress = round((completed_files / total_files) * 100) if total_files > 0 else 0

            # Update system progress directly (no F() expression needed since we're using the actual count)
            system.processing_progress = progress
            system.save(update_fields=["processing_progress"])

            from .tenant_permissions import progress_group_for_system

            # Send progress update through WebSocket
            channel_layer = get_channel_layer()
            async_to_sync(channel_layer.group_send)(
                progress_group_for_system(system.id),
                {
                    "type": "progress_message",
                    "message": json.dumps(
                        {
                            "type": "parsing_progress",
                            "system_id": system.id,
                            "progress": progress,
                            "total_files": total_files,
                            "completed_files": completed_files,
                            "status": system.status,
                        }
                    ),
                },
            )

            # Check if this is the last parser task for the system (queued or running).
            from processor.memory.constants import MEMORY_PARSER_NAME

            from .acquisition_parse_summary import remaining_incomplete_after_finishing_file

            if (
                remaining_incomplete_after_finishing_file(
                    system.id,
                    processed_file,
                    exclude_parser_names=(MEMORY_PARSER_NAME,),
                )
                == 0
            ):
                from .es_indices import CASE_ARTIFACT_ES_INDICES
                from .parsers.es_index_settings import refresh_es_indices

                parser_es = getattr(parser, "es", None)
                if parser_es is not None:
                    refresh_es_indices(parser_es, CASE_ARTIFACT_ES_INDICES)
                system.status = "Ready for Analysis"
                system.save(update_fields=["status"])
                logger.info(f"All parsing completed for system {system.name}")
                enrich_console_history_timestamps_task.delay(
                    system.organization.folder_path,
                    system.folder_path,
                )
                _enqueue_usn_path_enrichment(system)
                _enqueue_org_identity_sync(system.organization_id)
                _enqueue_host_process_sync(system.id)
                # Send final status so UI updates without refresh
                async_to_sync(channel_layer.group_send)(
                    progress_group_for_system(system.id),
                    {
                        "type": "progress_message",
                        "message": json.dumps(
                            {
                                "type": "parsing_progress",
                                "system_id": system.id,
                                "progress": 100,
                                "total_files": total_files,
                                "completed_files": completed_files,
                                "status": "Ready for Analysis",
                            }
                        ),
                    },
                )

            return result_dict

        except Exception as e:
            from .parse_file_status import (
                ERROR_PARSE,
                classify_exception,
                quarantine_fields,
            )

            if _should_mark_parser_failed(self, e):
                logger.error(f"Exception in parser: {str(e)}")
                error_class = classify_exception(e)
                if error_class in (ERROR_PARSE, "unknown"):
                    fields = quarantine_fields(
                        status="FAILED",
                        error_class=error_class if error_class != "unknown" else ERROR_PARSE,
                        reason=str(e),
                    )
                else:
                    fields = {
                        "status": "FAILED",
                        "error_class": error_class,
                        "error_message": str(e),
                        "quarantined": True,
                        "quarantine_reason": (f"Exhausted retries ({error_class}): {e}"),
                    }
                for key, value in fields.items():
                    setattr(processed_file, key, value)
            else:
                processed_file.error_class = classify_exception(e)
                logger.warning(
                    "Transient parser error processed_file_id=%s task_id=%s retry=%s/%s: %s",
                    processed_file.id,
                    self.request.id,
                    self.request.retries,
                    self.max_retries,
                    e,
                )
            raise

        finally:
            heartbeat_stop.set()
            heartbeat_thread.join(timeout=2)
            if processed_file.status != "PARSING":
                _mark_processed_file_terminal(processed_file)
                processed_file.save()
                logger.info(f"Saved ProcessedFile record with status {processed_file.status}")
                _reconcile_system_parsing_terminal_state(system.id)

    except Exception as e:
        logger.error(f"Error in parser task: {e}", exc_info=True)
        if "processed_file" in locals():
            pf = locals()["processed_file"]
            if pf.status in ("PARSING", "PENDING") and _should_mark_parser_failed(self, e):
                from .parse_file_status import ERROR_PARSE, classify_exception, quarantine_fields

                error_class = classify_exception(e)
                fields = quarantine_fields(
                    status="FAILED",
                    error_class=error_class if error_class != "unknown" else ERROR_PARSE,
                    reason=pf.error_message or str(e),
                )
                for key, value in fields.items():
                    setattr(pf, key, value)
                _mark_processed_file_terminal(pf)
                pf.save(
                    update_fields=[
                        "status",
                        "error_message",
                        "error_class",
                        "quarantined",
                        "quarantine_reason",
                        "completed_at",
                        "duration_ms",
                    ]
                )
                _reconcile_system_parsing_terminal_state(system.id)
        _safe_update_task_state(
            task=self,
            state="FAILURE",
            meta={"error": str(e), "traceback": traceback.format_exc()},
        )
        raise


@shared_task(ignore_result=True)
def reconcile_stale_parsing_all_systems() -> int:
    """Periodic beat: reclaim stranded Parses, then poison exhausted ones."""
    from django.core.cache import cache

    from .acquisition_parse_summary import reconcile_parsing_state_for_system
    from .system_display import PROCESSING_STATUSES

    lock_key = "fe:reconcile_stale_parsing_all_systems:lock"
    if not cache.add(lock_key, "1", timeout=55):
        return 0
    try:
        system_ids = set(
            ProcessedFile.objects.filter(status__in=("PARSING", "PENDING", "FAILED"))
            .values_list("system_id", flat=True)
            .distinct()
        )
        system_ids.update(
            System.objects.filter(status__in=PROCESSING_STATUSES).values_list("id", flat=True)
        )
        total = 0
        for system_id in system_ids:
            total += reconcile_parsing_state_for_system(system_id)
        return total
    finally:
        cache.delete(lock_key)


@shared_task(bind=True, max_retries=120, default_retry_delay=15)
def registry_supplemental_task(
    self,
    system_id: int,
    primary_processed_file_id: int,
    backup_items: list[dict],
    raw_folder: str,
) -> dict:
    """Run RegBack/.OLD fallback or supplemental parse after primary registry hive completes."""
    from .registry_hive_grouping import HiveSource

    try:
        primary_pf = ProcessedFile.objects.get(id=primary_processed_file_id, system_id=system_id)
    except ProcessedFile.DoesNotExist:
        return {"success": False, "error": "Primary ProcessedFile not found"}

    if primary_pf.status in ("PARSING", "PENDING"):
        raise self.retry()

    system = System.objects.select_related("organization").get(id=system_id)
    system_folder = _system_folder_path(system)
    fallback_mode = primary_pf.records_processed == 0

    dispatched: list[str] = []
    for backup in backup_items:
        file_path = backup["full_path"]
        hive_source = backup.get("hive_source", HiveSource.REGBACK.value)
        options = {
            "hive_source": hive_source,
            "raw_folder": raw_folder,
        }
        if not fallback_mode:
            options["supplemental_processed_file_id"] = primary_processed_file_id

        if ProcessedFile.objects.filter(
            system=system,
            file_path=file_path,
            parser_name=backup.get("parser") or "registry",
            status="COMPLETED",
        ).exists():
            logger.info(
                "Skipping already completed registry backup parser for %s",
                file_path,
            )
            continue

        parser_name = backup.get("parser") or "registry"
        processed_file = (
            ProcessedFile.objects.filter(
                system=system,
                file_path=file_path,
                parser_name=parser_name,
            )
            .exclude(status="COMPLETED")
            .order_by("-id")
            .first()
        )
        if processed_file is None:
            processed_file = ProcessedFile.objects.create(
                system=system,
                file_name=os.path.basename(file_path),
                file_path=file_path,
                file_type=backup.get("scanner") or "registry",
                parser_name=parser_name,
                status="PENDING",
                started_at=None,
                acquisition_job_id=primary_pf.acquisition_job_id,
            )
        elif processed_file.status != "PENDING":
            processed_file.status = "PENDING"
            processed_file.started_at = None
            processed_file.completed_at = None
            processed_file.duration_ms = None
            processed_file.error_message = None
            if primary_pf.acquisition_job_id is not None:
                processed_file.acquisition_job_id = primary_pf.acquisition_job_id
            processed_file.save(
                update_fields=[
                    "status",
                    "started_at",
                    "completed_at",
                    "duration_ms",
                    "error_message",
                    "acquisition_job_id",
                ]
            )
        options["processed_file_id"] = processed_file.id
        try:
            task = process_parser_task.delay(
                file_path,
                backup.get("parser") or "registry",
                backup.get("parser_params", ""),
                system.id,
                options,
            )
        except Exception as exc:
            _mark_processed_file_enqueue_failed(processed_file, exc)
            raise
        dispatched.append(task.id)

    if not dispatched:
        from .acquisition_parse_summary import reconcile_system_parsing_terminal_state

        reconcile_system_parsing_terminal_state(system_id)

    return {
        "success": True,
        "fallback_mode": fallback_mode,
        "dispatched_tasks": dispatched,
    }


@shared_task(ignore_result=True)
def sync_falcon_hosts_for_case(case_id: int) -> None:
    """
    Pull Falcon host inventory into Systems for one case (Celery worker).
    """
    from .crowdstrike_sync import sync_falcon_hosts
    from .models import Organization, OrganizationFalconIntegration

    case = Organization.objects.filter(id=case_id).first()
    if not case:
        logger.warning("sync_falcon_hosts_for_case: case %s not found", case_id)
        return
    integration = OrganizationFalconIntegration.objects.filter(organization=case).first()
    if not integration:
        logger.warning("sync_falcon_hosts_for_case: no Falcon integration for case %s", case_id)
        return
    try:
        stats = sync_falcon_hosts(case, integration)
        integration.last_sync_at = timezone.now()
        integration.last_error = ""
        integration.save(update_fields=["last_sync_at", "last_error"])
        logger.info(
            "Falcon host sync for case %s: created=%s updated=%s total=%s",
            case_id,
            stats.get("created"),
            stats.get("updated"),
            stats.get("total"),
        )
    except Exception as exc:
        integration.last_error = str(exc)[:8000]
        integration.save(update_fields=["last_error"])
        logger.exception("Falcon host sync failed for case %s", case_id)


@shared_task(ignore_result=True)
def collect_microsoft365_bec_for_org(organization_id: int) -> None:
    """Pull Microsoft 365 BEC sources for one organization (#832–#834, #839)."""
    from .bec_connectors.m365.collection import collect_m365_bec
    from .models import Organization, OrganizationMicrosoft365BecIntegration

    case = Organization.objects.filter(id=organization_id).first()
    integration = OrganizationMicrosoft365BecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not case or not integration or not integration.tenant_id:
        return
    if not integration.scheduled_collection_enabled:
        return
    try:
        collect_m365_bec(case, integration)
    except Exception:
        integration.last_error = "microsoft365 bec collection failed"
        integration.save(update_fields=["last_error"])
        logger.exception("Microsoft 365 BEC collection failed for org %s", organization_id)


@shared_task(ignore_result=True)
def collect_google_workspace_bec_for_org(organization_id: int) -> None:
    """Pull Google Workspace BEC sources for one organization (#836–#837, #839)."""
    from .bec_connectors.google_workspace.collection import collect_google_bec
    from .models import Organization, OrganizationGoogleWorkspaceBecIntegration

    case = Organization.objects.filter(id=organization_id).first()
    integration = OrganizationGoogleWorkspaceBecIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not case or not integration or not integration.impersonate_admin:
        return
    if not integration.scheduled_collection_enabled:
        return
    try:
        collect_google_bec(case, integration)
    except Exception:
        integration.last_error = "google workspace bec collection failed"
        integration.save(update_fields=["last_error"])
        logger.exception("Google Workspace BEC collection failed for org %s", organization_id)


@shared_task(ignore_result=True)
def collect_all_bec_integrations() -> None:
    """Periodic scheduled BEC preservation (#839)."""
    from .models import (
        OrganizationGoogleWorkspaceBecIntegration,
        OrganizationMicrosoft365BecIntegration,
    )

    m365_ids = list(
        OrganizationMicrosoft365BecIntegration.objects.filter(
            scheduled_collection_enabled=True,
            tenant_id__gt="",
        ).values_list("organization_id", flat=True)
    )
    google_ids = list(
        OrganizationGoogleWorkspaceBecIntegration.objects.filter(
            scheduled_collection_enabled=True,
            impersonate_admin__gt="",
        ).values_list("organization_id", flat=True)
    )
    for oid in m365_ids:
        collect_microsoft365_bec_for_org.delay(oid)
    for oid in google_ids:
        collect_google_workspace_bec_for_org.delay(oid)
    logger.info(
        "Queued BEC collection for %s M365 and %s Google org(s)",
        len(m365_ids),
        len(google_ids),
    )


@shared_task(ignore_result=True)
def sync_all_falcon_integrations() -> None:
    """Periodic: enqueue host sync for every case that has Falcon configured."""
    from .models import OrganizationFalconIntegration

    case_ids = list(OrganizationFalconIntegration.objects.values_list("organization_id", flat=True))
    for cid in case_ids:
        sync_falcon_hosts_for_case.delay(cid)
    logger.info("Queued Falcon host sync for %s case(s)", len(case_ids))


@shared_task(ignore_result=True)
def refresh_sentinelone_capabilities_for_org(organization_id: int) -> None:
    """Refresh token expiry + GET-only preflight for one SentinelOne integration."""
    from .models import OrganizationSentinelOneIntegration
    from .sentinelone_capabilities import sync_sentinelone_capabilities

    integration = OrganizationSentinelOneIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration:
        logger.warning(
            "refresh_sentinelone_capabilities_for_org: no integration for org %s",
            organization_id,
        )
        return
    try:
        result = sync_sentinelone_capabilities(integration)
        logger.info(
            "SentinelOne capability refresh for org %s: ok=%s expiry=%s",
            organization_id,
            result.get("ok"),
            result.get("token_expiry_status"),
        )
    except Exception:
        integration.last_error = "capability refresh failed"
        integration.save(update_fields=["last_error"])
        logger.exception("SentinelOne capability refresh failed for org %s", organization_id)


@shared_task(ignore_result=True)
def refresh_all_sentinelone_capabilities() -> None:
    """Daily: refresh expiry + capabilities for every SentinelOne integration."""
    from .models import OrganizationSentinelOneIntegration

    org_ids = list(
        OrganizationSentinelOneIntegration.objects.values_list("organization_id", flat=True)
    )
    for oid in org_ids:
        refresh_sentinelone_capabilities_for_org.delay(oid)
    logger.info("Queued SentinelOne capability refresh for %s org(s)", len(org_ids))


@shared_task(ignore_result=True)
def sync_sentinelone_hosts_for_org(organization_id: int) -> None:
    """
    Pull SentinelOne agent inventory into Systems for one organization.

    Refreshes token expiry at the start (Spec AC 7). Stops when the token is
    expired so syncs do not hammer the API.
    """
    from .models import Organization, OrganizationSentinelOneIntegration
    from .sentinelone_capabilities import (
        EXPIRY_EXPIRED,
        expiry_status_from_dates,
        read_and_store_token_expiry,
    )
    from .sentinelone_sync import sync_sentinelone_hosts

    case = Organization.objects.filter(id=organization_id).first()
    if not case:
        logger.warning("sync_sentinelone_hosts_for_org: org %s not found", organization_id)
        return
    integration = OrganizationSentinelOneIntegration.objects.filter(organization=case).first()
    if not integration:
        logger.warning(
            "sync_sentinelone_hosts_for_org: no SentinelOne integration for org %s",
            organization_id,
        )
        return

    try:
        expiry = read_and_store_token_expiry(integration)
        integration.refresh_from_db(fields=["token_created_at", "token_expires_at", "updated_at"])
        if expiry == EXPIRY_EXPIRED or (
            expiry_status_from_dates(integration.token_expires_at) == EXPIRY_EXPIRED
        ):
            integration.last_error = "token expired"
            integration.save(update_fields=["last_error", "updated_at"])
            logger.info(
                "SentinelOne host sync skipped for org %s: token expired",
                organization_id,
            )
            return

        stats = sync_sentinelone_hosts(case, integration)
        logger.info(
            "SentinelOne host sync for org %s: created=%s updated=%s total=%s",
            organization_id,
            stats.get("created"),
            stats.get("updated"),
            stats.get("total"),
        )

        sync_error = ""
        try:
            from .sentinelone_alerts import sync_sentinelone_threats_and_alerts

            alert_stats = sync_sentinelone_threats_and_alerts(case, integration)
            logger.info(
                "SentinelOne alerts sync for org %s: threats=%s alerts=%s indexed=%s skipped=%s",
                organization_id,
                alert_stats.get("threats"),
                alert_stats.get("alerts"),
                alert_stats.get("indexed"),
                alert_stats.get("skipped"),
            )
        except Exception as alert_exc:
            # Inventory still succeeded; record alerts failure without blocking last_sync_at.
            sync_error = f"alerts sync failed: {alert_exc}"[:8000]
            logger.exception("SentinelOne alerts sync failed for org %s", organization_id)

        try:
            from .sentinelone_activities import sync_sentinelone_activities

            activity_stats = sync_sentinelone_activities(case, integration)
            logger.info(
                "SentinelOne activities sync for org %s: activities=%s indexed=%s hwm=%s",
                organization_id,
                activity_stats.get("activities"),
                activity_stats.get("indexed"),
                activity_stats.get("activities_high_water_mark"),
            )
        except Exception as activity_exc:
            activity_msg = f"activities sync failed: {activity_exc}"[:8000]
            sync_error = f"{sync_error}; {activity_msg}" if sync_error else activity_msg
            logger.exception("SentinelOne activities sync failed for org %s", organization_id)

        integration.last_sync_at = timezone.now()
        integration.last_error = sync_error
        integration.save(update_fields=["last_sync_at", "last_error", "updated_at"])
    except Exception as exc:
        integration.last_error = str(exc)[:8000]
        integration.save(update_fields=["last_error", "updated_at"])
        logger.exception("SentinelOne host sync failed for org %s", organization_id)


@shared_task(ignore_result=True)
def sync_velociraptor_agents_for_org(organization_id: int) -> None:
    """Pull Velociraptor clients into Systems for one organization (AC 19, 22)."""
    from .models import Organization, OrganizationVelociraptorIntegration
    from .velociraptor_sync import SyncLockBusy, sync_velociraptor_agents

    case = Organization.objects.filter(id=organization_id).first()
    if not case:
        logger.warning("sync_velociraptor_agents_for_org: org %s not found", organization_id)
        return
    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        logger.warning(
            "sync_velociraptor_agents_for_org: no Velociraptor integration for org %s",
            organization_id,
        )
        return
    if integration.retries_paused:
        logger.info(
            "sync_velociraptor_agents_for_org: skipped org %s (retries paused)",
            organization_id,
        )
        return

    try:
        stats = sync_velociraptor_agents(case, integration)
        logger.info(
            "Velociraptor agent sync for org %s: created=%s updated=%s unchanged=%s "
            "total=%s batches=%s queries=%s",
            organization_id,
            stats.get("created"),
            stats.get("updated"),
            stats.get("unchanged"),
            stats.get("total"),
            stats.get("batches"),
            stats.get("query_count"),
        )
    except SyncLockBusy:
        logger.info(
            "sync_velociraptor_agents_for_org: lock busy for org %s",
            organization_id,
        )
    except Exception as exc:
        integration.last_error = str(exc)[:8000]
        integration.save(update_fields=["last_error", "updated_at"])
        logger.exception("Velociraptor agent sync failed for org %s", organization_id)


@shared_task(ignore_result=True)
def sync_all_velociraptor_agents() -> None:
    """Periodic: enqueue agent sync for every org with Velociraptor configured."""
    from .models import OrganizationVelociraptorIntegration

    org_ids = list(
        OrganizationVelociraptorIntegration.objects.filter(retries_paused=False).values_list(
            "organization_id", flat=True
        )
    )
    for oid in org_ids:
        sync_velociraptor_agents_for_org.delay(oid)
    logger.info("Queued Velociraptor agent sync for %s org(s)", len(org_ids))


@shared_task(ignore_result=True)
def import_velociraptor_alerts_for_org(organization_id: int) -> None:
    """Pull Velociraptor alerts into VelociraptorAlert rows for one organization (AC 25)."""
    from .edr_connectors.velociraptor.capabilities import apply_permanent_failure
    from .edr_connectors.velociraptor.errors import VelociraptorError
    from .models import Organization, OrganizationVelociraptorIntegration
    from .velociraptor_alerts import AlertImportLockBusy, import_velociraptor_alerts

    case = Organization.objects.filter(id=organization_id).first()
    if not case:
        logger.warning("import_velociraptor_alerts_for_org: org %s not found", organization_id)
        return
    integration = OrganizationVelociraptorIntegration.objects.filter(organization=case).first()
    if not integration:
        logger.warning(
            "import_velociraptor_alerts_for_org: no Velociraptor integration for org %s",
            organization_id,
        )
        return
    if integration.retries_paused:
        logger.info(
            "import_velociraptor_alerts_for_org: skipped org %s (retries paused)",
            organization_id,
        )
        return

    try:
        stats = import_velociraptor_alerts(case, integration)
        logger.info(
            "Velociraptor alert import for org %s: inserted=%s skipped=%s rows=%s",
            organization_id,
            stats.get("inserted"),
            stats.get("skipped"),
            stats.get("total_rows"),
        )
    except AlertImportLockBusy:
        logger.info(
            "import_velociraptor_alerts_for_org: lock busy for org %s",
            organization_id,
        )
    except VelociraptorError as exc:
        apply_permanent_failure(integration, exc)
        logger.warning(
            "Velociraptor alert import failed for org %s: %s",
            organization_id,
            exc.plain_message,
        )
    except Exception as exc:
        integration.last_error = str(exc)[:8000]
        integration.save(update_fields=["last_error", "updated_at"])
        logger.exception("Velociraptor alert import failed for org %s", organization_id)


@shared_task(ignore_result=True)
def import_all_velociraptor_alerts() -> None:
    """Periodic: enqueue alert import for every org with Velociraptor configured."""
    from .models import OrganizationVelociraptorIntegration

    org_ids = list(
        OrganizationVelociraptorIntegration.objects.filter(retries_paused=False).values_list(
            "organization_id", flat=True
        )
    )
    for oid in org_ids:
        import_velociraptor_alerts_for_org.delay(oid)
    logger.info("Queued Velociraptor alert import for %s org(s)", len(org_ids))


@shared_task(ignore_result=True)
def poll_velociraptor_collection_jobs_for_org(organization_id: int) -> None:
    """Poll open Velociraptor collection flows for one organization (Spec v3 C2)."""
    from .edr_connectors.velociraptor.collection_poll import poll_velociraptor_jobs_for_integration
    from .models import OrganizationVelociraptorIntegration

    integration = OrganizationVelociraptorIntegration.objects.filter(
        organization_id=organization_id
    ).first()
    if not integration:
        logger.warning(
            "poll_velociraptor_collection_jobs_for_org: no integration for org %s",
            organization_id,
        )
        return
    if integration.retries_paused:
        logger.info(
            "poll_velociraptor_collection_jobs_for_org: skipped org %s (retries paused)",
            organization_id,
        )
        return
    stats = poll_velociraptor_jobs_for_integration(integration)
    logger.info(
        "Velociraptor collection poll for org %s: %s",
        organization_id,
        stats,
    )


@shared_task(ignore_result=True)
def poll_all_velociraptor_collection_jobs() -> None:
    """Periodic: enqueue collection status poll for every org with Velociraptor configured."""
    from .models import OrganizationVelociraptorIntegration

    org_ids = list(
        OrganizationVelociraptorIntegration.objects.filter(retries_paused=False).values_list(
            "organization_id", flat=True
        )
    )
    for oid in org_ids:
        poll_velociraptor_collection_jobs_for_org.delay(oid)
    logger.info("Queued Velociraptor collection poll for %s org(s)", len(org_ids))


@shared_task(ignore_result=True)
def import_velociraptor_collection_job(job_id: int) -> None:
    """Import one existing Velociraptor collection into the evidence bucket (AC 29).

    Celery argument is the AcquisitionJob id only — never YAML or credentials.
    """
    from .edr_connectors.velociraptor.capabilities import apply_permanent_failure
    from .edr_connectors.velociraptor.errors import VelociraptorError
    from .edr_connectors.velociraptor.import_job import execute_import_job
    from .models import AcquisitionJob, OrganizationVelociraptorIntegration

    job = AcquisitionJob.objects.filter(id=job_id).select_related("organization", "system").first()
    if not job:
        logger.warning("import_velociraptor_collection_job: job %s not found", job_id)
        return
    integration = OrganizationVelociraptorIntegration.objects.filter(
        organization_id=job.organization_id
    ).first()
    if not integration:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = "The Velociraptor connection was removed. Files already stored are kept."
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        return
    try:
        result = execute_import_job(job)
        logger.info(
            "Velociraptor collection import job %s: status=%s succeeded=%s failed=%s",
            job_id,
            result.get("status"),
            (result.get("summary") or {}).get("succeeded"),
            (result.get("summary") or {}).get("failed"),
        )
    except VelociraptorError as exc:
        apply_permanent_failure(integration, exc)
        job.refresh_from_db()
        if job.status == AcquisitionJob.STATUS_RUNNING:
            job.status = AcquisitionJob.STATUS_FAILED
            job.error = exc.plain_message
            job.completed_at = timezone.now()
            job.save(update_fields=["status", "error", "completed_at"])
        logger.warning(
            "Velociraptor collection import job %s failed: %s", job_id, exc.plain_message
        )
    except Exception as exc:
        job.refresh_from_db()
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = str(exc)[:2000]
        job.completed_at = timezone.now()
        job.save(update_fields=["status", "error", "completed_at"])
        logger.exception("Velociraptor collection import job %s failed", job_id)


@shared_task(bind=True)
def run_acquisition_job(self, job_id: int) -> dict:
    """Execute a multi-artifact EDR acquisition job from the worker."""
    from .edr_collection.dispatch import dispatch_collection_job

    def on_progress(
        phase: str,
        message: str,
        current: int | None = None,
        total: int | None = None,
    ) -> None:
        self.update_state(
            state="PROGRESS",
            meta={
                "phase": phase,
                "message": message,
                "current": current,
                "total": total,
            },
        )

    return dispatch_collection_job(job_id, on_progress=on_progress)


@shared_task(bind=True)
def acquire_falcon_file(self, system_id: int, remote_path: str) -> dict:
    """
    Pull a file from a Falcon-managed host via RTR into the system acquisitions folder.
    """
    from .edr_connectors.crowdstrike import CrowdStrikeConnector
    from .falcon_acquire import acquire_file_from_device, ensure_acquisitions_dir
    from .falcon_crypto import decrypt_secret
    from .models import OrganizationFalconIntegration, System

    def on_progress(phase: str, message: str) -> None:
        self.update_state(
            state="PROGRESS",
            meta={"phase": phase, "message": message},
        )

    system = System.objects.select_related("organization").filter(id=system_id).first()
    if not system:
        return {"success": False, "error": "System not found."}

    integration = OrganizationFalconIntegration.objects.filter(
        organization=system.organization
    ).first()
    if not integration:
        return {"success": False, "error": "CrowdStrike Falcon is not configured."}

    meta = system.system_metadata or {}
    device_id = (meta.get("edr_system_id") or "").strip()
    if not device_id:
        return {"success": False, "error": "System has no Falcon device ID."}

    try:
        secret = decrypt_secret(integration.client_secret_encrypted)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    connector = CrowdStrikeConnector(
        integration.api_base_url.rstrip("/"),
        {"client_id": integration.client_id, "client_secret": secret},
    )

    save_dir = ensure_acquisitions_dir(system)
    on_progress("queued", "Starting acquisition")

    result = acquire_file_from_device(
        connector,
        device_id,
        remote_path,
        save_dir,
        on_progress=on_progress,
    )

    if result.success:
        from .storage_backends.upload import persist_and_upload_acquisition

        cloud_fields = persist_and_upload_acquisition(
            system,
            remote_path=result.remote_path,
            saved_path=result.saved_path,
            saved_filename=result.saved_filename,
            sha256=result.sha256,
            size_bytes=result.size_bytes,
            edr_provider="falcon",
            on_progress=on_progress,
        )
        return {
            "success": True,
            "message": f"Saved to acquisitions/{result.saved_filename}",
            "saved_path": result.saved_path,
            "saved_filename": result.saved_filename,
            "extracted_files": result.extracted_files,
            "size_bytes": result.size_bytes,
            "remote_path": result.remote_path,
            "sha256": result.sha256,
            "cloud_uploaded": cloud_fields["cloud_uploaded"],
            "cloud_object_key": cloud_fields["cloud_object_key"],
            "cloud_upload_error": cloud_fields["cloud_upload_error"],
            "acquisition_id": cloud_fields["acquisition_id"],
        }
    return {"success": False, "error": result.error or "Acquisition failed."}


@shared_task(
    bind=True,
    name="processor.tasks.run_detection_autorun",
    queue="detections",
    max_retries=2,
    default_retry_delay=60,
    autoretry_for=(ConnectionError, TimeoutError, OSError),
    soft_time_limit=25 * 60,
)
def run_detection_autorun(
    self,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    generation: int | None = None,
    include_sysmon: bool = False,
):
    """Post-EVTX-ingest detection autorun (REQ-ORC-003)."""
    from processor.parsers.detection.autorun import run_detection_autorun_for_scope

    logger.info(
        "Starting detection autorun org=%s system=%s processed_file=%s generation=%s sysmon=%s",
        organization_id,
        system_id,
        processed_file_id,
        generation,
        include_sysmon,
    )
    try:
        run = run_detection_autorun_for_scope(
            organization_id=organization_id,
            system_id=system_id,
            processed_file_id=processed_file_id,
            generation=generation,
            include_sysmon=include_sysmon,
        )
        return {
            "run_id": run.id,
            "status": run.status,
            "findings_emitted": run.findings_emitted,
        }
    except Exception as exc:
        logger.exception("Detection autorun failed: %s", exc)
        raise


@shared_task(
    bind=True,
    name="processor.tasks.run_esql_pack",
    queue="detections",
    max_retries=2,
    default_retry_delay=60,
    autoretry_for=(ConnectionError, TimeoutError, OSError),
    soft_time_limit=25 * 60,
)
def run_esql_pack(self, organization_id: int, system_id: int, run_id: int):
    """Host-page ES|QL platform-pack run (REQ-ED-011)."""
    from processor.parsers.detection.esql_pack import run_esql_pack_for_host

    logger.info(
        "Starting ES|QL pack run org=%s system=%s run=%s",
        organization_id,
        system_id,
        run_id,
    )
    try:
        run = run_esql_pack_for_host(
            organization_id=organization_id,
            system_id=system_id,
            run_id=run_id,
        )
        return {
            "run_id": run.id,
            "status": run.status,
            "findings_emitted": run.findings_emitted,
        }
    except Exception as exc:
        logger.exception("ES|QL pack run failed: %s", exc)
        raise


@shared_task(
    bind=True,
    name="processor.tasks.run_non_evtx_detection_autorun",
    queue="detections",
    max_retries=2,
    default_retry_delay=60,
    autoretry_for=(ConnectionError, TimeoutError, OSError),
    soft_time_limit=25 * 60,
)
def run_non_evtx_detection_autorun(
    self,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    debounce_bucket: int | None = None,
    generation: int | None = None,
    flush_deadline: float | None = None,
):
    """Debounced post-parse ES|QL platform-pack autorun for non-EVTX indexes."""
    from processor.parsers.detection.non_evtx_autorun import (
        maybe_flush_non_evtx_autorun,
        run_non_evtx_detection_autorun_for_scope,
    )

    logger.info(
        "Non-EVTX detection autorun org=%s system=%s file=%s bucket=%s flush=%s",
        organization_id,
        system_id,
        processed_file_id,
        debounce_bucket,
        flush_deadline,
    )
    try:
        if debounce_bucket is None:
            status = maybe_flush_non_evtx_autorun(
                organization_id=organization_id,
                system_id=system_id,
                processed_file_id=processed_file_id,
                flush_deadline=flush_deadline,
            )
            return {"dispatch": status}

        run = run_non_evtx_detection_autorun_for_scope(
            organization_id=organization_id,
            system_id=system_id,
            processed_file_id=processed_file_id,
            debounce_bucket=debounce_bucket,
            generation=generation,
        )
        return {
            "run_id": run.id,
            "status": run.status,
            "findings_emitted": run.findings_emitted,
        }
    except Exception as exc:
        logger.exception("Non-EVTX detection autorun failed: %s", exc)
        raise


@shared_task(
    bind=True,
    name="processor.tasks.run_signal_correlation_for_host",
    queue="detections",
    max_retries=2,
    default_retry_delay=60,
    autoretry_for=(ConnectionError, TimeoutError, OSError),
    soft_time_limit=10 * 60,
)
def run_signal_correlation_for_host(
    self,
    organization_id: int,
    system_id: int,
    detection_run_id: int,
    flush_deadline: float | None = None,
):
    """Debounced post-autorun signal correlation for one host scope."""
    from processor.parsers.detection.signal_correlation import (
        maybe_flush_signal_correlation,
        run_signal_correlation_for_host_scope,
    )

    logger.info(
        "Signal correlation org=%s system=%s run=%s flush=%s",
        organization_id,
        system_id,
        detection_run_id,
        flush_deadline,
    )
    try:
        if flush_deadline is not None:
            status = maybe_flush_signal_correlation(
                organization_id=organization_id,
                system_id=system_id,
                detection_run_id=detection_run_id,
                flush_deadline=flush_deadline,
            )
            if status in ("rescheduled", "no_state"):
                return {"dispatch": status}
        return run_signal_correlation_for_host_scope(
            organization_id=organization_id,
            system_id=system_id,
            detection_run_id=detection_run_id,
        )
    except Exception as exc:
        logger.exception("Signal correlation failed: %s", exc)
        raise


@shared_task(
    bind=True,
    acks_late=True,
    max_retries=2,
    default_retry_delay=30,
    queue="ingest",
)
def run_intake_pull_task(self, pull_id: int):
    """Pull from a client intake bucket (issue #481)."""
    from processor.disk_images.ingest import DiskImageIngestError
    from processor.veeam_backups.ingest import VeeamIngestError

    from .models import IntakePull
    from .storage_backends.intake import IntakeError, execute_intake_pull
    from .storage_backends.quota import QuotaExceededError

    pull = IntakePull.objects.select_related(
        "organization", "system", "cloud_bucket", "initiated_by"
    ).get(id=pull_id)
    try:
        result = execute_intake_pull(pull)
        return {
            "pull_id": pull.id,
            "status": pull.status,
            "created_count": result.created_count,
            "rejected_count": result.rejected_count,
            "skipped_non_zip": result.skipped_non_zip,
            "total_bytes": result.total_bytes,
            "hashes": result.hashes,
            "idempotent": result.idempotent,
        }
    except QuotaExceededError:
        return {
            "pull_id": pull.id,
            "status": pull.status,
            "error": "storage_quota_exceeded",
        }
    except (IntakeError, DiskImageIngestError, VeeamIngestError) as exc:
        return {"pull_id": pull.id, "status": pull.status, "error": str(exc)}
    except (ConnectionError, TimeoutError, OSError) as exc:
        logger.warning("Transient intake pull error pull_id=%s", pull_id)
        raise self.retry(exc=exc)
    except Exception:
        logger.exception("intake_pull_task failed pull_id=%s", pull_id)
        raise
