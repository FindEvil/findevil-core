"""Celery tasks for FileVault MFT resident stream extraction and 4104 recovery."""

from __future__ import annotations

import logging
import os
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

from celery import shared_task
from django.conf import settings
from django.db import transaction
from django.utils import timezone as django_timezone

from .models import FileVaultFile, Organization, ProcessedFile, System
from .parsers.mft.mft2es import (
    _resolve_fe_mft_path,
    build_fe_mft_resident_extract_cmd,
)
from .resident_lnk import (
    RECOVER_LNK_BATCH_SIZE,
    build_recovered_lnk_filename,
    chunked,
    filevault_row_is_lnk_candidate,
    is_lnk_candidate,
    recovered_lnk_dirname,
    sha256_file,
    sha256_hex,
    strip_dontrun,
)
from .storage_backends.filevault import (
    compute_file_hashes,
    create_filevault_file_from_local,
    filevault_list_filename,
    iter_filevault_object,
)
from .storage_backends.quota import QuotaExceededError
from .storage_backends.resolver import resolve_storage_for_organization
from .storage_backends.scratch import cleanup_scratch_dir, scratch_job_dir
from .storage_backends.upload import download_resolved_object

logger = logging.getLogger(__name__)

try:
    from botocore.exceptions import BotoCoreError, ClientError

    _TRANSIENT_STORAGE_ERRORS = (ClientError, BotoCoreError, OSError)
except ImportError:
    _TRANSIENT_STORAGE_ERRORS = (OSError,)


def _mft_extract_failure_is_final(task: object, exc: BaseException) -> bool:
    """Only count failed MFT extracts after Celery exhausts transient retries."""
    if not isinstance(exc, _TRANSIENT_STORAGE_ERRORS):
        return True
    retries = int(getattr(getattr(task, "request", None), "retries", 0) or 0)
    max_retries = int(getattr(task, "max_retries", 0) or 0)
    return retries >= max_retries


def _get_system_raw_folder(system: System) -> str:
    return os.path.join(
        settings.MEDIA_ROOT,
        system.organization.folder_path,
        system.folder_path,
        "raw",
    )


def _empty_scan_progress() -> dict:
    return {
        "mfts_discovered": 0,
        "mfts_processed": 0,
        "files_extracted": 0,
        "files_uploaded": 0,
        "errors": [],
    }


def _merge_scan_progress(org: Organization, **updates) -> None:
    org_id = org.pk
    with transaction.atomic():
        locked = Organization.objects.select_for_update().get(pk=org_id)
        progress = dict(locked.filevault_scan_progress or _empty_scan_progress())
        for key, value in updates.items():
            if key == "errors" and isinstance(value, list):
                progress.setdefault("errors", []).extend(value)
            elif key in (
                "mfts_discovered",
                "mfts_processed",
                "files_extracted",
                "files_uploaded",
            ):
                progress[key] = int(progress.get(key, 0)) + int(value)
            else:
                progress[key] = value
        Organization.objects.filter(pk=org_id).update(filevault_scan_progress=progress)


def _finalize_scan_if_complete(org_id: int) -> None:
    with transaction.atomic():
        org = Organization.objects.select_for_update().get(id=org_id)
        progress = org.filevault_scan_progress or _empty_scan_progress()
        discovered = int(progress.get("mfts_discovered", 0))
        processed = int(progress.get("mfts_processed", 0))
        if discovered == 0 or processed < discovered:
            return
        errors = progress.get("errors") or []
        if errors and processed == 0:
            status = Organization.FILEVAULT_SCAN_FAILED
        elif errors:
            status = Organization.FILEVAULT_SCAN_PARTIAL
        else:
            status = Organization.FILEVAULT_SCAN_COMPLETED
        Organization.objects.filter(pk=org_id).update(
            filevault_scan_status=status,
            filevault_last_scan_at=django_timezone.now(),
        )


def discover_mft_paths_for_system(system: System) -> list[str]:
    """Find reachable $MFT files under raw/ and from completed ProcessedFile rows."""
    paths: set[str] = set()
    raw_folder = _get_system_raw_folder(system)
    if os.path.isdir(raw_folder):
        for root, _dirs, files in os.walk(raw_folder):
            for name in files:
                if name.upper() == "$MFT" or name.upper().endswith("$MFT"):
                    full = os.path.join(root, name)
                    if os.path.isfile(full):
                        paths.add(full)

    for pf in ProcessedFile.objects.filter(
        system=system,
        parser_name__in=["mft", "mft2es"],
        status="COMPLETED",
    ):
        if pf.file_path and os.path.isfile(pf.file_path):
            paths.add(pf.file_path)

    return sorted(paths)


def _resolve_mft_local_path(
    system: System,
    *,
    mft_path: str | None,
    mft_object_key: str | None,
    scratch_dir: str,
) -> str:
    if mft_path and os.path.isfile(mft_path):
        return mft_path
    if mft_object_key:
        org = system.organization
        resolved = resolve_storage_for_organization(org)
        dest = os.path.join(scratch_dir, "$MFT")
        download_resolved_object(resolved, mft_object_key, dest)
        return dest
    raise FileNotFoundError("MFT path not found and no object key provided")


def _run_fe_mft_extract(mft_path: str, extract_dir: str) -> None:
    fe_mft_path = _resolve_fe_mft_path()
    if not fe_mft_path.is_file():
        raise FileNotFoundError(f"fe-mft not found at {fe_mft_path}")
    try:
        os.chmod(fe_mft_path, 0o755)
    except OSError:
        pass
    os.makedirs(extract_dir, mode=0o700, exist_ok=True)
    cmd = build_fe_mft_resident_extract_cmd(fe_mft_path, extract_dir, mft_path)
    logger.info("FileVault %s: %s", fe_mft_path.name, " ".join(cmd))
    result = subprocess.run(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"{fe_mft_path.name} extract failed: {result.stderr}")


def _enqueue_resident_lnk_recovery(
    organization_id: int,
    system_id: int,
    filevault_file_ids: list[int],
) -> int:
    """Enqueue chunked Celery batches; returns number of ids queued."""
    ids = [int(i) for i in filevault_file_ids if i]
    if not ids:
        return 0
    queued = 0
    for batch in chunked(ids, RECOVER_LNK_BATCH_SIZE):
        filevault_recover_resident_lnk_task.delay(organization_id, system_id, batch)
        queued += len(batch)
    logger.info(
        "Queued resident LNK recovery org=%s system=%s count=%s",
        organization_id,
        system_id,
        queued,
    )
    return queued


def _process_extracted_files(
    org: Organization,
    system: System,
    extract_dir: str,
    *,
    update_progress: bool = True,
) -> dict:
    max_files = settings.FILEVAULT_MAX_FILES_PER_MFT
    max_bytes = settings.FILEVAULT_MAX_BYTES_PER_MFT
    files_extracted = 0
    files_uploaded = 0
    bytes_processed = 0
    errors: list[str] = []
    limit_hit = False
    lnk_candidate_ids: list[int] = []

    dontrun_files = sorted(Path(extract_dir).rglob("*.dontrun"))
    for file_path in dontrun_files:
        if not file_path.is_file():
            continue
        if files_extracted >= max_files:
            limit_hit = True
            errors.append(
                f"MFT on {system.name} exceeded file limit ({max_files}); remaining streams skipped."
            )
            break
        size = file_path.stat().st_size
        if bytes_processed + size > max_bytes:
            limit_hit = True
            errors.append(
                f"MFT on {system.name} exceeded byte limit ({max_bytes}); remaining streams skipped."
            )
            break

        files_extracted += 1
        bytes_processed += size
        try:
            try:
                scratch_rel = str(file_path.relative_to(extract_dir)).replace("\\", "/")
            except ValueError:
                scratch_rel = file_path.name
            row = create_filevault_file_from_local(
                org,
                system,
                str(file_path),
                source="mft",
                scratch_name=scratch_rel,
            )
            peek = b""
            try:
                with open(file_path, "rb") as handle:
                    peek = handle.read(4)
            except OSError:
                peek = b""
            looks_lnk = is_lnk_candidate(
                filename=scratch_rel,
                path=file_path,
                peek_bytes=peek,
            )
            if row is not None:
                files_uploaded += 1
                if looks_lnk or filevault_row_is_lnk_candidate(row):
                    lnk_candidate_ids.append(int(row.id))
            elif looks_lnk:
                # Vault dedupe skipped upload; still recover into lnk index if needed.
                try:
                    _md5, sha = compute_file_hashes(str(file_path))
                    existing = FileVaultFile.objects.filter(
                        system=system,
                        hash_sha256=sha,
                        status=FileVaultFile.STATUS_AVAILABLE,
                    ).first()
                    if existing is not None:
                        lnk_candidate_ids.append(int(existing.id))
                except Exception:
                    pass
        except QuotaExceededError as exc:
            errors.append(f"Quota exceeded for {system.name}: {exc}")
            break
        except Exception as exc:
            logger.warning("FileVault upload failed for %s: %s", file_path, exc)
            errors.append(str(exc))

    if update_progress:
        _merge_scan_progress(
            org,
            files_extracted=files_extracted,
            files_uploaded=files_uploaded,
            errors=errors,
        )

    lnk_queued = _enqueue_resident_lnk_recovery(org.id, system.id, lnk_candidate_ids)

    return {
        "files_extracted": files_extracted,
        "files_uploaded": files_uploaded,
        "limit_hit": limit_hit,
        "errors": errors,
        "lnk_candidates": len(lnk_candidate_ids),
        "lnk_recovery_queued": lnk_queued,
    }


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=3,
    default_retry_delay=30,
)
def filevault_extract_mft_resident_task(
    self,
    organization_id: int,
    system_id: int,
    mft_path: str | None = None,
    mft_object_key: str | None = None,
):
    """Extract resident streams from one MFT and upload to FileVault."""
    org = Organization.objects.get(id=organization_id)
    if not org.filevault_enabled:
        logger.info("FileVault disabled for org %s; skipping extract", organization_id)
        return {"skipped": True, "reason": "disabled"}

    system = System.objects.select_related("organization").get(
        id=system_id,
        organization_id=organization_id,
    )

    job_id = f"fv-{system_id}-{uuid.uuid4().hex[:12]}"
    job_dir = scratch_job_dir(job_id)
    extract_dir = os.path.join(job_dir, "resident_data")

    try:
        local_mft = _resolve_mft_local_path(
            system,
            mft_path=mft_path,
            mft_object_key=mft_object_key,
            scratch_dir=job_dir,
        )
        _run_fe_mft_extract(local_mft, extract_dir)
        stats = _process_extracted_files(org, system, extract_dir)
        _merge_scan_progress(org, mfts_processed=1)
        _finalize_scan_if_complete(organization_id)
        return stats
    except Exception as exc:
        logger.error("FileVault extract failed for system %s: %s", system_id, exc)
        if _mft_extract_failure_is_final(self, exc):
            _merge_scan_progress(org, mfts_processed=1, errors=[str(exc)])
            _finalize_scan_if_complete(organization_id)
        raise
    finally:
        cleanup_scratch_dir(job_dir)


def _parse_iso_to_ms(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except (ValueError, TypeError, OSError):
        return None


def _recover_4104_for_system(
    system: System,
    *,
    script_id: str | None = None,
    time_range_start: str | None = None,
    time_range_end: str | None = None,
) -> dict:
    """Reassemble 4104 scripts from ES and upload to FileVault."""
    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.parsers.detection.reassembly_4104 import (
        build_4104_reassemblies,
        filevault_metadata_for_4104,
        search_4104_fragment_hits,
        vault_filename_for_4104,
    )
    from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

    org = system.organization
    if not org.filevault_enabled:
        return {"skipped": True, "reason": "disabled", "files_uploaded": 0}

    case_name = get_case_name_for_es(org)
    system_name = get_system_name_for_es(system)
    es = elasticsearch_client_from_settings()
    hits = search_4104_fragment_hits(es, case_name=case_name, system_name=system_name)
    items = build_4104_reassemblies(hits)

    if script_id:
        want = str(script_id).strip().lower()
        items = [i for i in items if i.script_uid.lower() == want]

    start_ms = _parse_iso_to_ms(time_range_start)
    end_ms = _parse_iso_to_ms(time_range_end)
    if start_ms is not None or end_ms is not None:
        filtered = []
        for item in items:
            t = item.earliest_time_ms
            if t is None:
                continue
            if start_ms is not None and t < start_ms:
                continue
            if end_ms is not None and t > end_ms:
                continue
            filtered.append(item)
        items = filtered

    max_scripts = getattr(settings, "FILEVAULT_MAX_SCRIPTS_PER_4104_RUN", 5000)
    max_bytes = getattr(settings, "FILEVAULT_MAX_BYTES_PER_4104_SCRIPT", 5 * 1024**2)

    job_id = f"fv4104-{system.id}-{uuid.uuid4().hex[:12]}"
    job_dir = scratch_job_dir(job_id)
    files_uploaded = 0
    files_skipped = 0
    errors: list[str] = []

    try:
        for idx, item in enumerate(items):
            if idx >= max_scripts:
                errors.append(
                    f"4104 recovery on {system.name} hit script limit ({max_scripts}); remaining skipped."
                )
                break
            raw = item.combined_text.encode("utf-8", errors="replace")
            if len(raw) > max_bytes:
                files_skipped += 1
                errors.append(
                    f"Script {item.script_uid} exceeds byte limit ({max_bytes}); skipped."
                )
                continue

            display = vault_filename_for_4104(item.path_hint, item.script_uid)
            scratch_path = os.path.join(job_dir, f"{idx}_{uuid.uuid4().hex[:8]}.ps1.dontrun")
            with open(scratch_path, "wb") as handle:
                handle.write(raw)

            collected_at = None
            if item.earliest_time_ms is not None:
                try:
                    collected_at = datetime.fromtimestamp(
                        item.earliest_time_ms / 1000.0, tz=timezone.utc
                    )
                except (ValueError, TypeError, OSError):
                    collected_at = None

            meta = filevault_metadata_for_4104(item, case_name=case_name, system_name=system_name)
            try:
                row = create_filevault_file_from_local(
                    org,
                    system,
                    scratch_path,
                    source="4104",
                    scratch_name=os.path.basename(scratch_path),
                    metadata=meta,
                    filename=display,
                    original_path=item.path_hint,
                    collected_at=collected_at,
                )
                if row is not None:
                    files_uploaded += 1
                else:
                    files_skipped += 1
            except QuotaExceededError as exc:
                errors.append(f"Quota exceeded for {system.name}: {exc}")
                break
            except Exception as exc:
                logger.warning("4104 FileVault upload failed: %s", exc)
                errors.append(str(exc))
    finally:
        cleanup_scratch_dir(job_dir)

    logger.info(
        "4104 FileVault recovery system=%s uploaded=%s skipped=%s errors=%s",
        system.id,
        files_uploaded,
        files_skipped,
        len(errors),
    )
    return {
        "files_uploaded": files_uploaded,
        "files_skipped": files_skipped,
        "errors": errors,
    }


def _known_lnk_content_hashes(system: System) -> set[str]:
    """
    Collect content SHA-256 values already known for this system's LNK artifacts.

    Prefers ES ``unmapped.content_sha256``; lazily hashes COMPLETED lnk2es
    ProcessedFile paths that are still on disk when ES lacks hashes.
    """
    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

    known: set[str] = set()
    org = system.organization
    case_name = get_case_name_for_es(org)
    system_name = get_system_name_for_es(system)
    es = elasticsearch_client_from_settings()

    try:
        resp = es.search(
            index="lnk",
            body={
                "size": 0,
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": case_name}},
                            {"term": {"system_name": system_name}},
                            {"exists": {"field": "unmapped.content_sha256"}},
                        ]
                    }
                },
                "aggs": {
                    "hashes": {
                        "terms": {
                            "field": "unmapped.content_sha256",
                            "size": 10000,
                        }
                    }
                },
            },
            ignore_unavailable=True,
            allow_no_indices=True,
        )
        buckets = ((resp.get("aggregations") or {}).get("hashes") or {}).get("buckets") or []
        for bucket in buckets:
            key = bucket.get("key")
            if key:
                known.add(str(key).lower())
    except Exception as exc:
        logger.warning("LNK hash aggregation failed system=%s: %s", system.id, exc)

    # Lazy backfill: hash on-disk COMPLETED lnk2es inputs not yet represented.
    for pf in ProcessedFile.objects.filter(
        system=system,
        parser_name="lnk2es",
        status="COMPLETED",
    ).only("file_path"):
        path = pf.file_path
        if not path or not os.path.isfile(path):
            continue
        try:
            digest = sha256_file(path).lower()
        except OSError:
            continue
        if digest in known:
            continue
        known.add(digest)
        # Best-effort update of ES docs that match this source_path (no-op if none).
        try:
            es.update_by_query(
                index="lnk",
                body={
                    "script": {
                        "source": "ctx._source.unmapped.content_sha256 = params.h",
                        "lang": "painless",
                        "params": {"h": digest},
                    },
                    "query": {
                        "bool": {
                            "must": [
                                {"term": {"case_name": case_name}},
                                {"term": {"system_name": system_name}},
                                {"term": {"unmapped.source_path.keyword": path.replace("\\", "/")}},
                            ]
                        }
                    },
                },
                conflicts="proceed",
                ignore_unavailable=True,
                refresh=False,
            )
        except Exception:
            pass

    return known


def _lnk_hash_exists_in_es(system: System, content_sha256: str) -> bool:
    from processor.parsers.base_parser import elasticsearch_client_from_settings
    from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

    digest = (content_sha256 or "").strip().lower()
    if not digest:
        return False
    org = system.organization
    case_name = get_case_name_for_es(org)
    system_name = get_system_name_for_es(system)
    es = elasticsearch_client_from_settings()
    try:
        resp = es.search(
            index="lnk",
            body={
                "size": 0,
                "track_total_hits": True,
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": case_name}},
                            {"term": {"system_name": system_name}},
                            {"term": {"unmapped.content_sha256": digest}},
                        ]
                    }
                },
            },
            ignore_unavailable=True,
            allow_no_indices=True,
        )
        total = (resp.get("hits") or {}).get("total") or 0
        if isinstance(total, dict):
            return int(total.get("value") or 0) > 0
        return int(total) > 0
    except Exception as exc:
        logger.debug("LNK hash exists check failed: %s", exc)
        return False


def _download_filevault_bytes(org: Organization, row: FileVaultFile) -> bytes:
    chunks, _name = iter_filevault_object(org, row)
    return b"".join(chunks)


def _recover_resident_lnk_rows(
    system: System,
    filevault_file_ids: list[int],
) -> dict:
    """Write new recovered LNKs under raw/recovered/lnk/ and dispatch lnk2es."""
    from processor.tasks import _dispatch_parser_task

    org = system.organization
    if not org.filevault_enabled:
        return {"skipped": True, "reason": "disabled", "dispatched": 0, "skipped_dup": 0}

    raw_folder = _get_system_raw_folder(system)
    out_dir = recovered_lnk_dirname(raw_folder)
    os.makedirs(out_dir, mode=0o700, exist_ok=True)

    known_hashes = _known_lnk_content_hashes(system)
    dispatched = 0
    skipped_dup = 0
    skipped_other = 0
    errors: list[str] = []

    rows = list(
        FileVaultFile.objects.filter(
            id__in=filevault_file_ids,
            system=system,
            source="mft",
            status=FileVaultFile.STATUS_AVAILABLE,
        )
    )
    for row in rows:
        try:
            if not filevault_row_is_lnk_candidate(row):
                # Magic check via download head only when basename ambiguous
                try:
                    data = _download_filevault_bytes(org, row)
                except Exception as exc:
                    skipped_other += 1
                    errors.append(f"fv:{row.id} download failed: {exc}")
                    continue
                if not is_lnk_candidate(peek_bytes=data[:4], filename=row.filename):
                    skipped_other += 1
                    continue
            else:
                data = _download_filevault_bytes(org, row)

            if not is_lnk_candidate(peek_bytes=data[:4], filename=row.filename):
                # Basename said lnk but magic wrong — still try if basename matched
                if not filevault_row_is_lnk_candidate(row):
                    skipped_other += 1
                    continue

            digest = (row.hash_sha256 or sha256_hex(data)).strip().lower()
            if digest in known_hashes or _lnk_hash_exists_in_es(system, digest):
                known_hashes.add(digest)
                skipped_dup += 1
                continue

            meta = row.metadata if isinstance(row.metadata, dict) else {}
            ref = str(meta.get("reference_number") or "").strip()
            display_name = filevault_list_filename(row, meta)
            out_name = build_recovered_lnk_filename(
                original_basename=display_name or strip_dontrun(row.filename or "shortcut.lnk"),
                reference_number=ref or None,
                filevault_id=int(row.id),
            )
            dest = os.path.join(out_dir, out_name)
            if ProcessedFile.objects.filter(
                system=system,
                file_path=dest,
                parser_name="lnk2es",
                status="COMPLETED",
            ).exists():
                skipped_dup += 1
                known_hashes.add(digest)
                continue

            with open(dest, "wb") as handle:
                handle.write(data)

            task_id = _dispatch_parser_task(
                system,
                {
                    "full_path": dest,
                    "scanner": "lnk",
                    "file_type": "LNK",
                    "parser_info": {"parser": "lnk2es", "parser_params": ""},
                },
            )
            if task_id:
                dispatched += 1
                known_hashes.add(digest)
            else:
                skipped_dup += 1
                known_hashes.add(digest)
        except Exception as exc:
            logger.warning(
                "Resident LNK recovery failed fv=%s system=%s: %s",
                row.id,
                system.id,
                exc,
            )
            errors.append(f"fv:{row.id}: {exc}")

    return {
        "dispatched": dispatched,
        "skipped_dup": skipped_dup,
        "skipped_other": skipped_other,
        "errors": errors,
        "candidates": len(rows),
    }


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=3,
    default_retry_delay=30,
)
def filevault_recover_resident_lnk_task(
    self,
    organization_id: int,
    system_id: int,
    filevault_file_ids: list[int] | None = None,
):
    """Recover resident LNK FileVault rows into raw/recovered/lnk/ and queue lnk2es."""
    org = Organization.objects.get(id=organization_id)
    if not org.filevault_enabled:
        return {"skipped": True, "reason": "disabled"}
    system = System.objects.select_related("organization").get(
        id=system_id,
        organization_id=organization_id,
    )
    ids = list(filevault_file_ids or [])
    return _recover_resident_lnk_rows(system, ids)


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=3,
    default_retry_delay=30,
)
def filevault_recover_resident_lnk_backfill_task(
    self,
    organization_id: int,
    system_id: int | None = None,
):
    """
    Backfill: queue recovery for already-vaulted resident LNK FileVaultFile rows.

    Does not re-run fe-mft. Safe to re-run (hash / ProcessedFile dedupe).
    """
    org = Organization.objects.get(id=organization_id)
    if not org.filevault_enabled:
        return {"skipped": True, "reason": "disabled"}

    systems = System.objects.filter(organization_id=organization_id)
    if system_id is not None:
        systems = systems.filter(id=system_id)

    total_queued = 0
    per_system: list[dict] = []
    for system in systems:
        qs = FileVaultFile.objects.filter(
            system=system,
            source="mft",
            status=FileVaultFile.STATUS_AVAILABLE,
        ).only("id", "filename", "original_path", "metadata")
        ids = [int(row.id) for row in qs if filevault_row_is_lnk_candidate(row)]
        queued = _enqueue_resident_lnk_recovery(organization_id, system.id, ids)
        total_queued += queued
        per_system.append({"system_id": system.id, "candidates": len(ids), "queued": queued})

    return {"queued": total_queued, "systems": per_system}


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=3,
    default_retry_delay=30,
)
def filevault_recover_4104_task(
    self,
    system_id: int,
    script_id: str | None = None,
    time_range_start: str | None = None,
    time_range_end: str | None = None,
):
    """Recover reassembled PowerShell 4104 scripts into FileVault for one system."""
    from processor.views_filevault import release_recover_4104_lock

    system = System.objects.select_related("organization").get(id=system_id)
    try:
        return _recover_4104_for_system(
            system,
            script_id=script_id,
            time_range_start=time_range_start,
            time_range_end=time_range_end,
        )
    finally:
        release_recover_4104_lock(system_id)


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=3,
    default_retry_delay=30,
)
def filevault_scan_mft_task(self, organization_id: int):
    """Discover MFT artifacts across org systems and fan out extract + 4104 tasks."""
    with transaction.atomic():
        org = Organization.objects.select_for_update().get(id=organization_id)
        if not org.filevault_enabled:
            return {"skipped": True, "reason": "disabled"}
        if org.filevault_scan_status == Organization.FILEVAULT_SCAN_SCANNING:
            progress = org.filevault_scan_progress or _empty_scan_progress()
            discovered = int(progress.get("mfts_discovered", 0))
            processed = int(progress.get("mfts_processed", 0))
            if discovered > 0 or processed > 0:
                logger.info(
                    "FileVault scan already in progress for org %s; skipping duplicate coordinator",
                    organization_id,
                )
                return {"skipped": True, "reason": "already_scanning"}
        Organization.objects.filter(pk=org.pk).update(
            filevault_scan_status=Organization.FILEVAULT_SCAN_SCANNING,
            filevault_scan_progress=_empty_scan_progress(),
        )
    org.refresh_from_db()

    mft_jobs: list[tuple[int, str]] = []
    errors: list[str] = []
    systems = list(System.objects.filter(organization_id=organization_id))

    for system in systems:
        try:
            for path in discover_mft_paths_for_system(system):
                mft_jobs.append((system.id, path))
        except Exception as exc:
            errors.append(f"Discovery failed for system {system.id}: {exc}")

    _merge_scan_progress(org, mfts_discovered=len(mft_jobs), errors=errors)

    for system_id, path in mft_jobs:
        filevault_extract_mft_resident_task.delay(
            organization_id,
            system_id,
            mft_path=path,
        )

    # Backfill PowerShell scripts from already-indexed EVTX (fire-and-forget).
    for system in systems:
        filevault_recover_4104_task.delay(system.id)

    if not mft_jobs:
        final_status = (
            Organization.FILEVAULT_SCAN_COMPLETED
            if not errors
            else Organization.FILEVAULT_SCAN_FAILED
        )
        Organization.objects.filter(pk=org.pk).update(
            filevault_scan_status=final_status,
            filevault_last_scan_at=django_timezone.now(),
        )
        return {
            "mfts_discovered": 0,
            "status": final_status,
            "errors": errors,
            "systems_4104_queued": len(systems),
        }

    return {
        "mfts_discovered": len(mft_jobs),
        "status": Organization.FILEVAULT_SCAN_SCANNING,
        "errors": errors,
        "systems_4104_queued": len(systems),
    }


@shared_task(
    bind=True,
    acks_late=True,
    autoretry_for=_TRANSIENT_STORAGE_ERRORS,
    max_retries=2,
    default_retry_delay=30,
)
def filevault_acquire_sentinelone_threat_task(self, system_id: int, threat_id: str) -> dict:
    """
    Fetch a SentinelOne threat file and store it in FileVault (source=sentinelone).

    Staff confirmation and capability gates happen in the API view before queue.
    """
    from .integration_crypto import decrypt_secret
    from .models import OrganizationSentinelOneIntegration
    from .sentinelone_capabilities import connector_for_integration
    from .sentinelone_threat_file import acquire_threat_file_into_filevault

    def on_progress(phase: str, message: str) -> None:
        self.update_state(state="PROGRESS", meta={"phase": phase, "message": message})

    system = System.objects.select_related("organization").filter(id=system_id).first()
    if not system:
        return {"success": False, "error": "System not found."}

    integration = OrganizationSentinelOneIntegration.objects.filter(
        organization=system.organization
    ).first()
    if not integration:
        return {"success": False, "error": "SentinelOne is not configured for this organization."}

    try:
        decrypt_secret(integration.api_token_encrypted)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    connector = connector_for_integration(integration)
    result = acquire_threat_file_into_filevault(
        system=system,
        integration=integration,
        connector=connector,
        threat_id=str(threat_id),
        on_progress=on_progress,
    )
    if result.success:
        return {
            "success": True,
            "filevault_file_id": result.filevault_file_id,
            "filename": result.filename,
            "original_path": result.original_path,
            "size_bytes": result.size_bytes,
            "sha256": result.sha256,
            "source": "sentinelone",
            "metadata": result.metadata,
        }
    payload = {
        "success": False,
        "error": result.error,
        "error_code": result.error_code or None,
        "source": "sentinelone",
    }
    if result.error_code == "storage_quota_exceeded":
        payload.update(result.metadata or {})
    return payload
