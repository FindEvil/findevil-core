"""Detection autorun orchestration."""

from __future__ import annotations

import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from processor.models import (
    Detection,
    DetectionAutorunLease,
    DetectionRun,
    Organization,
    ProcessedFile,
    System,
)
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.finding_builder import build_detection_finding
from processor.parsers.detection.findings_es import (
    FINDINGS_INDEX_ALIAS,
    bulk_upsert_findings,
    ensure_findings_index_and_alias,
)
from processor.parsers.detection.reassembly_4104 import reassemble_4104_fragments
from processor.parsers.detection.rule_engine import TranslatedRule
from processor.parsers.detection.sigma_engine import (
    SigmaRuleEngine,
    inject_tenant_scope,
    is_evtx_compatible_sigma_content,
)
from processor.parsers.detection.sigma_esql import is_platform_pack_repo
from processor.parsers.evtx.evtx import EVTXParser
from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

logger = logging.getLogger(__name__)

# Bump when autorun selection/query semantics change so completed runs re-fire.
DETECTION_RUN_SCHEMA_VERSION = "4"
DEFAULT_MAX_CONCURRENCY = 4
DEFAULT_MAX_HITS = 500
DEFAULT_RULE_TIMEOUT = "30s"
_PURGE_RULE_ID_CHUNK = 500
_RULE_LIST_CACHE_TTL = 300
_TRANSLATED_CACHE_TTL = 3600
_ACTIVE_LEASE_STATUSES = frozenset({"queued", "running"})
_DEFAULT_SOFT_TIME_LIMIT = 25 * 60
_DEFAULT_STALE_GRACE_SECONDS = 120
_NO_PROGRESS_STALE_SECONDS = 300


def _source_repo_substring() -> str:
    return getattr(settings, "DETECTION_AUTORUN_SOURCE_REPO_SUBSTRING", "hayabusa")


def compute_idempotency_key(case_name: str, system_name: str, generation: int) -> str:
    payload = f"{case_name}|{system_name}|{DETECTION_RUN_SCHEMA_VERSION}|gen={generation}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _is_hayabusa_detection(detection: Detection) -> bool:
    needle = (_source_repo_substring() or "").strip().lower()
    if not needle:
        return False
    repo = (detection.source_repo or "").lower()
    path = (detection.source_path or "").lower()
    return needle in repo or needle in path


def _is_sysmon_pack_detection(detection: Detection) -> bool:
    path = (detection.source_path or "").replace("\\", "/").lower()
    return "/sysmon/" in f"/{path}" or path.startswith("sysmon/")


def _autorun_rule_list_cache_key(*, include_sysmon: bool) -> str:
    from django.db.models import Count, Max

    qs = Detection.objects.filter(type="sigma", is_enabled=True)
    agg = qs.aggregate(n=Count("id"), latest=Max("updated_at"))
    stamp = agg["latest"].isoformat() if agg["latest"] else "none"
    return (
        f"detection_autorun_rule_ids:v{DETECTION_RUN_SCHEMA_VERSION}:"
        f"{_source_repo_substring()}:sysmon={int(include_sysmon)}:"
        f"n={agg['n']}:t={stamp}"
    )


def invalidate_autorun_rule_caches() -> None:
    """Drop cached rule id lists (call after pack sync if desired)."""
    for include_sysmon in (False, True):
        cache.delete(_autorun_rule_list_cache_key(include_sysmon=include_sysmon))


def select_autorun_rules(
    organization_id: int | None = None,
    *,
    include_sysmon: bool = False,
) -> list[Detection]:
    """Hayabusa Windows-compatible Sigma rules for EVTX autorun.

    organization_id is accepted for API compatibility but does not filter rules.
    SigmaHQ and non-Windows products are excluded. Sysmon pack rules are included
    only when include_sysmon=True.
    """
    del organization_id
    cache_key = _autorun_rule_list_cache_key(include_sysmon=include_sysmon)
    cached_ids = cache.get(cache_key)
    if cached_ids is not None:
        return list(Detection.objects.filter(id__in=cached_ids, is_enabled=True).order_by("id"))

    compatible: list[Detection] = []
    ids: list[int] = []
    for detection in Detection.objects.filter(type="sigma", is_enabled=True).order_by("id"):
        if is_platform_pack_repo(detection.source_repo):
            continue
        if not _is_hayabusa_detection(detection):
            continue
        if _is_sysmon_pack_detection(detection) and not include_sysmon:
            continue
        if not is_evtx_compatible_sigma_content(detection.content or ""):
            continue
        compatible.append(detection)
        ids.append(detection.id)

    cache.set(cache_key, ids, _RULE_LIST_CACHE_TTL)
    return compatible


def incompatible_sigma_rule_ids() -> list[str]:
    """Stable rule ids for Sigma detections whose logsource is not EVTX-compatible."""
    cache_key = f"detection_incompatible_rule_ids:v{DETECTION_RUN_SCHEMA_VERSION}"
    cached = cache.get(cache_key)
    if cached is not None:
        return list(cached)

    ids: list[str] = []
    for detection in Detection.objects.filter(type="sigma").iterator(chunk_size=200):
        if is_evtx_compatible_sigma_content(detection.content or ""):
            continue
        rule_id = detection.stable_rule_id()
        if rule_id:
            ids.append(rule_id)
    cache.set(cache_key, ids, _RULE_LIST_CACHE_TTL)
    return ids


def purge_incompatible_findings(
    es,
    *,
    case_name: str,
    system_name: str | None = None,
) -> int:
    """Delete findings produced by non-Windows logsource rules for a case (and optional host)."""
    rule_ids = incompatible_sigma_rule_ids()
    if not rule_ids:
        return 0

    deleted_total = 0
    for offset in range(0, len(rule_ids), _PURGE_RULE_ID_CHUNK):
        chunk = rule_ids[offset : offset + _PURGE_RULE_ID_CHUNK]
        must: list[dict[str, Any]] = [
            {"term": {"case_name": case_name}},
            {"term": {"type": "detection_finding"}},
            {"terms": {"unmapped.rule_id": chunk}},
        ]
        if system_name:
            must.append({"term": {"system_name": system_name}})
        try:
            resp = es.delete_by_query(
                index=FINDINGS_INDEX_ALIAS,
                body={"query": {"bool": {"must": must}}},
                refresh=True,
                conflicts="proceed",
            )
            deleted_total += int(resp.get("deleted") or 0)
        except Exception:
            logger.exception(
                "Failed purging incompatible findings case=%s system=%s chunk=%s",
                case_name,
                system_name,
                len(chunk),
            )
            raise
    if deleted_total:
        logger.info(
            "Purged %s incompatible-logsource findings case=%s system=%s",
            deleted_total,
            case_name,
            system_name,
        )
    return deleted_total


def _translated_cache_key(detection: Detection) -> str:
    content = detection.content or ""
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
    return f"detection_translated:v{DETECTION_RUN_SCHEMA_VERSION}:{detection.id}:{digest}"


def _translate_cached(engine: SigmaRuleEngine, detection: Detection) -> TranslatedRule:
    key = _translated_cache_key(detection)
    cached = cache.get(key)
    if cached is not None:
        return cached
    translated = engine.translate(detection)
    cache.set(key, translated, _TRANSLATED_CACHE_TTL)
    return translated


_AUTORUN_EVTX_SOURCE_FIELDS = (
    "time",
    "message",
    "script.script_content",
    "script.uid",
    "device.name",
    "device.type_id",
    "metadata.original_event_uid",
    "metadata.event_code",
    "metadata.log_name",
    "unmapped.record_id",
    "unmapped.event_id",
    "unmapped.channel",
    "unmapped.message_number",
    "unmapped.message_total",
    "unmapped.script_block_id",
)


def _execute_rule(
    engine: SigmaRuleEngine,
    detection: Detection,
    es,
    *,
    case_name: str,
    system_name: str,
    max_hits: int,
) -> tuple[list[dict[str, Any]], str | None]:
    """Run one rule; return (finding_docs, error_message)."""
    if not is_evtx_compatible_sigma_content(detection.content or ""):
        return [], "skipped_incompatible_logsource"
    if not engine.supported(detection):
        return [], "skipped_unsupported"

    try:
        translated = _translate_cached(engine, detection)
        scoped = inject_tenant_scope(
            translated["es_query"],
            case_name=case_name,
            system_name=system_name,
        )
        resp = es.search(
            index="evtx",
            body={
                "size": max_hits,
                "_source": list(_AUTORUN_EVTX_SOURCE_FIELDS),
                "query": scoped,
            },
            timeout=DEFAULT_RULE_TIMEOUT,
        )
        total = resp.get("hits", {}).get("total")
        if isinstance(total, dict):
            total_val = total.get("value", 0)
        else:
            total_val = int(total or 0)
        if total_val > max_hits:
            logger.warning(
                "detection_rule_hit_cap_exceeded rule_id=%s total=%s cap=%s",
                translated["rule_id"],
                total_val,
                max_hits,
            )

        findings: list[dict[str, Any]] = []
        for hit in resp.get("hits", {}).get("hits") or []:
            findings.append(
                build_detection_finding(
                    translated,
                    hit,
                    case_name=case_name,
                    system_name=system_name,
                )
            )
        return findings, None
    except Exception as exc:
        logger.exception("Rule execution failed detection_id=%s: %s", detection.id, exc)
        return [], str(exc)


def _detection_run_soft_time_limit() -> int:
    return int(getattr(settings, "DETECTION_AUTORUN_SOFT_TIME_LIMIT", _DEFAULT_SOFT_TIME_LIMIT))


def _detection_run_stale_grace_seconds() -> int:
    return int(
        getattr(settings, "DETECTION_AUTORUN_STALE_GRACE_SECONDS", _DEFAULT_STALE_GRACE_SECONDS)
    )


def _maybe_fail_stale_running_run(run_id: int) -> bool:
    """Mark orphaned running detection runs failed. Returns True if recovered."""
    run = DetectionRun.objects.filter(id=run_id, status="running").first()
    if run is None or not run.started_at:
        return False
    age = (timezone.now() - run.started_at).total_seconds()
    soft_limit = _detection_run_soft_time_limit()
    grace = _detection_run_stale_grace_seconds()
    no_progress_stale = run.rules_completed == 0 and age > _NO_PROGRESS_STALE_SECONDS
    # Wall-clock recovery applies only when no rules have completed. Runs with
    # progress may legitimately exceed the Celery soft limit (thread pool work).
    wall_stale = run.rules_completed == 0 and age > soft_limit + grace
    if not (no_progress_stale or wall_stale):
        return False
    DetectionRun.objects.filter(id=run_id, status="running").update(
        status="failed",
        completed_at=timezone.now(),
        error=(
            f"Autorun stalled in running state for {int(age)}s "
            f"(no-progress limit {_NO_PROGRESS_STALE_SECONDS}s or "
            f"wall limit {soft_limit}s + {grace}s grace)."
        ),
    )
    logger.warning(
        "Recovered stale detection autorun run_id=%s age=%ss rules_completed=%s",
        run_id,
        int(age),
        run.rules_completed,
    )
    return True


def _lease_has_active_run(lease: DetectionAutorunLease) -> bool:
    if lease.active_run_id is None:
        return False
    if _maybe_fail_stale_running_run(lease.active_run_id):
        return False
    status = (
        DetectionRun.objects.filter(id=lease.active_run_id).values_list("status", flat=True).first()
    )
    return status in _ACTIVE_LEASE_STATUSES


def enqueue_detection_autorun(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    include_sysmon: bool = False,
) -> str:
    """Coalesce system-scoped autorun enqueue. Returns 'dispatched' | 'coalesced' | 'skipped'."""
    from processor.tasks import run_detection_autorun

    with transaction.atomic():
        lease, _ = DetectionAutorunLease.objects.select_for_update().get_or_create(
            organization_id=organization_id,
            system_id=system_id,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_EVTX,
        )
        lease.latest_processed_file_id = processed_file_id
        if include_sysmon:
            lease.include_sysmon = True

        if _lease_has_active_run(lease):
            lease.needs_rerun = True
            lease.save(
                update_fields=[
                    "needs_rerun",
                    "include_sysmon",
                    "latest_processed_file",
                    "updated_at",
                ]
            )
            logger.info(
                "Coalesced detection autorun org=%s system=%s processed_file=%s",
                organization_id,
                system_id,
                processed_file_id,
            )
            return "coalesced"

        lease.generation = int(lease.generation or 0) + 1
        lease.needs_rerun = False
        lease.save(
            update_fields=[
                "generation",
                "needs_rerun",
                "include_sysmon",
                "latest_processed_file",
                "updated_at",
            ]
        )
        generation = lease.generation
        include_sysmon_flag = lease.include_sysmon

    run_detection_autorun.delay(
        organization_id=organization_id,
        system_id=system_id,
        processed_file_id=processed_file_id,
        generation=generation,
        include_sysmon=include_sysmon_flag,
    )
    return "dispatched"


def run_detection_autorun_for_scope(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    generation: int | None = None,
    include_sysmon: bool = False,
) -> DetectionRun:
    """Main autorun entry point (called from Celery task)."""
    organization = Organization.objects.get(id=organization_id)
    system = System.objects.select_related("organization").get(id=system_id)
    processed_file = ProcessedFile.objects.get(id=processed_file_id)

    case_name = get_case_name_for_es(organization)
    system_name = get_system_name_for_es(system)

    with transaction.atomic():
        lease, _ = DetectionAutorunLease.objects.select_for_update().get_or_create(
            organization_id=organization_id,
            system_id=system_id,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_EVTX,
        )
        if generation is None:
            lease.generation = int(lease.generation or 0) + 1
            generation = lease.generation
        else:
            lease.generation = max(int(lease.generation or 0), int(generation))
        if include_sysmon:
            lease.include_sysmon = True

        include_sysmon = lease.include_sysmon
        idempotency_key = compute_idempotency_key(case_name, system_name, generation)

        terminal = DetectionRun.objects.filter(
            idempotency_key=idempotency_key,
            status__in=("completed", "partial", "skipped"),
        ).first()
        if terminal:
            # Do not clear active_run here: a stale duplicate task for an older
            # generation must not wipe the lease pointer to a newer in-flight run.
            logger.info(
                "Skipping autorun; existing run status=%s key=%s",
                terminal.status,
                idempotency_key,
            )
            return terminal

        run = DetectionRun.objects.filter(
            idempotency_key=idempotency_key,
            status="running",
        ).first()
        if run is None:
            failed = DetectionRun.objects.filter(
                idempotency_key=idempotency_key,
                status="failed",
            ).first()
            if failed:
                if int(lease.generation or 0) > int(generation):
                    logger.info(
                        "Skipping stale autorun redelivery; generation superseded key=%s",
                        idempotency_key,
                    )
                    return failed
                failed.status = "running"
                failed.completed_at = None
                failed.error = ""
                failed.started_at = timezone.now()
                failed.processed_file = processed_file
                failed.save(
                    update_fields=[
                        "status",
                        "completed_at",
                        "error",
                        "started_at",
                        "processed_file",
                    ]
                )
                run = failed
                logger.info(
                    "Resuming failed autorun run_id=%s key=%s",
                    run.id,
                    idempotency_key,
                )
            else:
                run = DetectionRun.objects.create(
                    organization=organization,
                    system=system,
                    processed_file=processed_file,
                    status="running",
                    idempotency_key=idempotency_key,
                    started_at=timezone.now(),
                )
        else:
            # Celery redelivery after worker crash must resume the orphaned run
            # instead of exiting early and leaving the lease stuck forever.
            run.started_at = timezone.now()
            run.save(update_fields=["started_at"])
            logger.info(
                "Taking over in-flight autorun run_id=%s key=%s",
                run.id,
                idempotency_key,
            )
        lease.active_run = run
        lease.needs_rerun = False
        lease.latest_processed_file = processed_file
        lease.save(
            update_fields=[
                "active_run",
                "needs_rerun",
                "latest_processed_file",
                "generation",
                "include_sysmon",
                "updated_at",
            ]
        )

    rules = select_autorun_rules(organization_id, include_sysmon=include_sysmon)
    run.rules_total = len(rules)
    run.save(update_fields=["rules_total"])

    if not rules:
        run.status = "skipped"
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "completed_at"])
        _finish_lease_and_maybe_rerun(
            organization_id=organization_id,
            system_id=system_id,
            run=run,
        )
        return run

    es = elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)
    parser = EVTXParser()
    parser.ensure_evtx_v2_index_and_alias()
    from processor.parsers.es_index_settings import refresh_es_indices
    from processor.parsers.evtx.evtx import INDEX_ALIAS as EVTX_INDEX_ALIAS

    purge_incompatible_findings(es, case_name=case_name, system_name=system_name)
    refresh_es_indices(es, [EVTX_INDEX_ALIAS])
    reassemble_4104_fragments(es, case_name=case_name, system_name=system_name)

    engine = SigmaRuleEngine()
    max_concurrency = getattr(
        settings, "DETECTION_AUTORUN_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY
    )
    max_hits = getattr(settings, "DETECTION_AUTORUN_MAX_HITS", DEFAULT_MAX_HITS)

    all_findings: list[dict[str, Any]] = []
    errors: list[str] = []
    rules_completed = 0
    findings_written = 0
    wrote_findings = False

    def _flush_findings(pending: list[dict[str, Any]]) -> list[dict[str, Any]]:
        nonlocal findings_written, wrote_findings
        if not pending:
            return []
        success, fail = bulk_upsert_findings(es, pending)
        findings_written += int(success)
        wrote_findings = wrote_findings or int(success) > 0
        if fail:
            errors.append(f"bulk upsert errors: {fail}")
        return []

    with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
        futures = {
            pool.submit(
                _execute_rule,
                engine,
                detection,
                es,
                case_name=case_name,
                system_name=system_name,
                max_hits=max_hits,
            ): detection
            for detection in rules
        }
        for future in as_completed(futures):
            detection = futures[future]
            rules_completed += 1
            try:
                findings, err = future.result()
                if err in ("skipped_unsupported", "skipped_incompatible_logsource"):
                    logger.info(
                        "Skipped rule detection_id=%s reason=%s",
                        detection.id,
                        err,
                    )
                elif err:
                    errors.append(f"rule {detection.id}: {err}")
                else:
                    all_findings.extend(findings)
                    if len(all_findings) >= 200:
                        all_findings = _flush_findings(all_findings)
            except Exception as exc:
                errors.append(f"rule {detection.id}: {exc}")

            run.rules_completed = rules_completed
            run.findings_emitted = findings_written + len(all_findings)
            if rules_completed == 1 or rules_completed % 10 == 0 or rules_completed == len(rules):
                run.save(update_fields=["rules_completed", "findings_emitted"])

    all_findings = _flush_findings(all_findings)
    run.findings_emitted = findings_written

    if wrote_findings:
        from processor.parsers.detection.findings_es import FINDINGS_INDEX_ALIAS

        refresh_es_indices(es, [FINDINGS_INDEX_ALIAS])
    run.completed_at = timezone.now()
    if errors and wrote_findings:
        run.status = "partial"
    elif errors:
        run.status = "failed"
    else:
        run.status = "completed"
    run.error = "\n".join(errors[:50])
    run.save(
        update_fields=["status", "completed_at", "error", "findings_emitted", "rules_completed"]
    )
    if run.status in ("completed", "partial"):
        try:
            from processor.forensics_ai_hooks import maybe_enqueue_auto_triage_after_detection_run

            maybe_enqueue_auto_triage_after_detection_run(run)
        except Exception:
            logger.exception(
                "Auto-triage hook failed for detection run %s org=%s",
                run.id,
                organization_id,
            )
    _finish_lease_and_maybe_rerun(
        organization_id=organization_id,
        system_id=system_id,
        run=run,
    )
    return run


def _finish_lease_and_maybe_rerun(
    *,
    organization_id: int,
    system_id: int,
    run: DetectionRun,
) -> None:
    """Clear active lease; if coalesced work arrived, dispatch one trailing run."""
    from processor.tasks import run_detection_autorun

    with transaction.atomic():
        try:
            lease = DetectionAutorunLease.objects.select_for_update().get(
                organization_id=organization_id,
                system_id=system_id,
                autorun_kind=DetectionAutorunLease.AUTORUN_KIND_EVTX,
            )
        except DetectionAutorunLease.DoesNotExist:
            return

        if lease.active_run_id == run.id:
            lease.active_run = None

        needs_rerun = lease.needs_rerun
        pf_id = lease.latest_processed_file_id
        include_sysmon = lease.include_sysmon
        if needs_rerun and pf_id:
            lease.needs_rerun = False
            lease.generation = int(lease.generation or 0) + 1
            generation = lease.generation
            lease.save(
                update_fields=[
                    "active_run",
                    "needs_rerun",
                    "generation",
                    "updated_at",
                ]
            )
        else:
            lease.save(update_fields=["active_run", "updated_at"])
            return

    run_detection_autorun.delay(
        organization_id=organization_id,
        system_id=system_id,
        processed_file_id=pf_id,
        generation=generation,
        include_sysmon=include_sysmon,
    )
    logger.info(
        "Dispatched trailing detection autorun org=%s system=%s generation=%s",
        organization_id,
        system_id,
        generation,
    )
