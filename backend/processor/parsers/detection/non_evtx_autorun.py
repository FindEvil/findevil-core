"""Debounced per-host post-parse ES|QL detection autorun for non-EVTX indexes."""

from __future__ import annotations

import hashlib
import logging
import time
from typing import Any

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from processor.models import (
    DetectionAutorunLease,
    DetectionRun,
    Organization,
    ProcessedFile,
    System,
)
from processor.parser_registry import known_parser_names
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.autorun import _lease_has_active_run
from processor.parsers.detection.esql_pack import (
    PACK_RUN_HIT_CAP,
    _translated_for,
    host_index_has_data,
    select_platform_pack_rules,
)
from processor.parsers.detection.finding_builder import build_detection_finding
from processor.parsers.detection.findings_es import (
    bulk_upsert_findings,
    ensure_findings_index_and_alias,
)
from processor.parsers.detection.signals_es import ensure_signals_index_and_alias
from processor.parsers.detection.sigma_esql import (
    compile_sigma_to_esql,
    execute_esql_query,
    hits_from_esql_response,
    inject_esql_tenant_scope,
    is_platform_pack_repo,
)
from processor.parsers.detection.sigma_rule_tier import (
    SigmaAutorunTier,
    sigma_autorun_tier_from_content,
    sigma_rule_eligible_for_post_parse_autorun,
)
from processor.parsers.detection.signal_emission import (
    build_detection_signal,
    emit_detection_signals,
)
from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

logger = logging.getLogger(__name__)

NON_EVTX_AUTORUN_SCHEMA_VERSION = "2"
_DEBOUNCE_CACHE_PREFIX = "non_evtx_autorun_debounce:v1"
_NON_EVTX_PARSER_EXCLUDE = frozenset({"evtx"})


def non_evtx_autorun_debounce_seconds() -> int:
    return int(getattr(settings, "NON_EVTX_AUTORUN_DEBOUNCE_SECONDS", 120))


def non_evtx_autorun_max_wait_seconds() -> int:
    return int(getattr(settings, "NON_EVTX_AUTORUN_MAX_WAIT_SECONDS", 600))


def parser_name_triggers_non_evtx_detection_autorun(parser_name: str) -> bool:
    if parser_name in _NON_EVTX_PARSER_EXCLUDE:
        return False
    return parser_name in known_parser_names()


def _debounce_cache_key(organization_id: int, system_id: int) -> str:
    return f"{_DEBOUNCE_CACHE_PREFIX}:{organization_id}:{system_id}"


def _celery_task_id(organization_id: int, system_id: int) -> str:
    return f"non-evtx-autorun-{organization_id}-{system_id}"


def compute_non_evtx_idempotency_key(case_name: str, system_name: str, debounce_bucket: int) -> str:
    payload = (
        f"{case_name}|{system_name}|{NON_EVTX_AUTORUN_SCHEMA_VERSION}|"
        f"{debounce_bucket}|non_evtx_autorun"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _flush_deadline(first_at: float, last_at: float) -> float:
    debounce = non_evtx_autorun_debounce_seconds()
    max_wait = non_evtx_autorun_max_wait_seconds()
    return min(last_at + debounce, first_at + max_wait)


def schedule_non_evtx_detection_autorun(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
) -> None:
    """Extend sliding debounce and queue a delayed flush task (never blocks caller)."""
    from processor.tasks import run_non_evtx_detection_autorun

    now = time.time()
    debounce = non_evtx_autorun_debounce_seconds()
    max_wait = non_evtx_autorun_max_wait_seconds()
    key = _debounce_cache_key(organization_id, system_id)
    state = cache.get(key) or {}
    if not state:
        state = {
            "first_at": now,
            "debounce_bucket": int(now // debounce) * debounce,
        }
    state["last_at"] = now
    state["processed_file_id"] = processed_file_id
    cache.set(key, state, timeout=max_wait + 180)

    flush_at = _flush_deadline(float(state["first_at"]), float(state["last_at"]))
    countdown = max(0.0, flush_at - now)
    task_id = _celery_task_id(organization_id, system_id)
    try:
        run_non_evtx_detection_autorun.apply_async(
            kwargs={
                "organization_id": organization_id,
                "system_id": system_id,
                "processed_file_id": processed_file_id,
                "flush_deadline": flush_at,
            },
            countdown=countdown,
            task_id=task_id,
        )
    except Exception:
        logger.exception(
            "Failed to schedule non-EVTX detection autorun org=%s system=%s",
            organization_id,
            system_id,
        )


def enqueue_non_evtx_detection_autorun(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    debounce_bucket: int,
) -> str:
    """Acquire lease and dispatch immediate pack run. Returns dispatch status."""
    from processor.tasks import run_non_evtx_detection_autorun

    with transaction.atomic():
        lease, _ = DetectionAutorunLease.objects.select_for_update().get_or_create(
            organization_id=organization_id,
            system_id=system_id,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_NON_EVTX,
        )
        lease.latest_processed_file_id = processed_file_id

        if _lease_has_active_run(lease):
            lease.needs_rerun = True
            lease.save(update_fields=["needs_rerun", "latest_processed_file", "updated_at"])
            logger.info(
                "Coalesced non-EVTX detection autorun org=%s system=%s",
                organization_id,
                system_id,
            )
            return "coalesced"

        lease.generation = int(lease.generation or 0) + 1
        lease.needs_rerun = False
        lease.save(
            update_fields=[
                "generation",
                "needs_rerun",
                "latest_processed_file",
                "updated_at",
            ]
        )
        generation = lease.generation

    run_non_evtx_detection_autorun.delay(
        organization_id=organization_id,
        system_id=system_id,
        processed_file_id=processed_file_id,
        debounce_bucket=debounce_bucket,
        generation=generation,
        flush_deadline=None,
    )
    return "dispatched"


def run_non_evtx_detection_autorun_for_scope(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    debounce_bucket: int,
    generation: int | None = None,
) -> DetectionRun:
    organization = Organization.objects.get(id=organization_id)
    system = System.objects.select_related("organization").get(id=system_id)
    processed_file = ProcessedFile.objects.get(id=processed_file_id)
    case_name = get_case_name_for_es(organization)
    system_name = get_system_name_for_es(system)
    idempotency_key = compute_non_evtx_idempotency_key(case_name, system_name, debounce_bucket)

    with transaction.atomic():
        lease, _ = DetectionAutorunLease.objects.select_for_update().get_or_create(
            organization_id=organization_id,
            system_id=system_id,
            autorun_kind=DetectionAutorunLease.AUTORUN_KIND_NON_EVTX,
        )
        if generation is None:
            lease.generation = int(lease.generation or 0) + 1
            generation = lease.generation
        else:
            lease.generation = max(int(lease.generation or 0), int(generation))

        terminal = DetectionRun.objects.filter(
            idempotency_key=idempotency_key,
            status__in=("completed", "partial", "skipped"),
        ).first()
        if terminal:
            logger.info(
                "Skipping non-EVTX autorun; existing run status=%s key=%s",
                terminal.status,
                idempotency_key,
            )
            return terminal

        run = DetectionRun.objects.filter(
            idempotency_key=idempotency_key,
            status="running",
        ).first()
        if run is None:
            run = DetectionRun.objects.create(
                organization=organization,
                system=system,
                processed_file=processed_file,
                status="running",
                idempotency_key=idempotency_key,
                started_at=timezone.now(),
            )
        else:
            run.started_at = timezone.now()
            run.save(update_fields=["started_at"])

        lease.active_run = run
        lease.needs_rerun = False
        lease.latest_processed_file = processed_file
        lease.save(
            update_fields=[
                "active_run",
                "needs_rerun",
                "latest_processed_file",
                "generation",
                "updated_at",
            ]
        )

    rules = [
        d
        for d in select_platform_pack_rules()
        if is_platform_pack_repo(d.source_repo)
        and sigma_rule_eligible_for_post_parse_autorun(d.content or "")
    ]

    run.rules_total = len(rules)
    run.save(update_fields=["rules_total"])

    if not rules:
        run.status = "skipped"
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "completed_at"])
        from processor.parsers.detection.signal_correlation import (
            schedule_signal_correlation_after_autorun,
        )

        schedule_signal_correlation_after_autorun(
            organization_id=organization_id,
            system_id=system_id,
            detection_run_id=run.id,
        )
        _finish_non_evtx_lease(organization_id=organization_id, system_id=system_id, run=run)
        return run

    es = elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)
    ensure_signals_index_and_alias(es)
    index_has_data: dict[str, bool] = {}
    all_findings: list[dict[str, Any]] = []
    all_signals: list[dict[str, Any]] = []
    completed = 0

    for detection in rules:
        completed += 1
        tier = sigma_autorun_tier_from_content(detection.content or "")
        result = compile_sigma_to_esql(detection.content or "")
        if not result.valid or not result.esql or not result.index or result.index == "evtx":
            run.rules_completed = completed
            run.save(update_fields=["rules_completed"])
            continue
        if result.index not in index_has_data:
            index_has_data[result.index] = host_index_has_data(
                es,
                index=result.index,
                case_name=case_name,
                system_name=system_name,
            )
        if not index_has_data[result.index]:
            run.rules_completed = completed
            run.save(update_fields=["rules_completed"])
            continue
        scoped = inject_esql_tenant_scope(
            result.esql,
            case_name=case_name,
            system_name=system_name,
            size=PACK_RUN_HIT_CAP,
        )
        try:
            raw = execute_esql_query(scoped)
        except Exception as exc:
            logger.warning("Non-EVTX ES|QL query failed detection_id=%s: %s", detection.id, exc)
            run.rules_completed = completed
            run.save(update_fields=["rules_completed"])
            continue
        hits = hits_from_esql_response(
            raw if isinstance(raw, dict) else {},
            result.index,
        )
        translated = _translated_for(detection, result)
        for hit in hits:
            if tier == SigmaAutorunTier.SIGNAL:
                all_signals.append(
                    build_detection_signal(
                        translated,
                        hit,
                        case_name=case_name,
                        system_name=system_name,
                        source_index=result.index,
                        organization_id=organization_id,
                        rule_engine="esql",
                        detection_run_id=run.id,
                        rule_content=detection.content or "",
                    )
                )
            else:
                all_findings.append(
                    build_detection_finding(
                        translated,
                        hit,
                        case_name=case_name,
                        system_name=system_name,
                        source_index=result.index,
                        rule_engine="esql",
                    )
                )
        run.rules_completed = completed
        run.findings_emitted = len(all_findings)
        run.save(update_fields=["rules_completed", "findings_emitted"])

    if all_signals:
        emit_detection_signals(es, all_signals, detection_run_id=run.id)

    if all_findings:
        success, _fail = bulk_upsert_findings(es, all_findings)
        run.findings_emitted = success

    run.status = "completed"
    run.completed_at = timezone.now()
    run.save(update_fields=["status", "completed_at", "findings_emitted", "rules_completed"])
    from processor.parsers.detection.signal_correlation import (
        schedule_signal_correlation_after_autorun,
    )

    schedule_signal_correlation_after_autorun(
        organization_id=organization_id,
        system_id=system_id,
        detection_run_id=run.id,
    )
    _finish_non_evtx_lease(organization_id=organization_id, system_id=system_id, run=run)
    return run


def _finish_non_evtx_lease(
    *,
    organization_id: int,
    system_id: int,
    run: DetectionRun,
) -> None:
    from processor.tasks import run_non_evtx_detection_autorun

    with transaction.atomic():
        try:
            lease = DetectionAutorunLease.objects.select_for_update().get(
                organization_id=organization_id,
                system_id=system_id,
                autorun_kind=DetectionAutorunLease.AUTORUN_KIND_NON_EVTX,
            )
        except DetectionAutorunLease.DoesNotExist:
            return

        if lease.active_run_id == run.id:
            lease.active_run = None

        needs_rerun = lease.needs_rerun
        pf_id = lease.latest_processed_file_id
        if needs_rerun and pf_id:
            lease.needs_rerun = False
            lease.generation = int(lease.generation or 0) + 1
            generation = lease.generation
            debounce = non_evtx_autorun_debounce_seconds()
            bucket = int(time.time() // debounce) * debounce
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

    run_non_evtx_detection_autorun.delay(
        organization_id=organization_id,
        system_id=system_id,
        processed_file_id=pf_id,
        debounce_bucket=bucket,
        generation=generation,
        flush_deadline=None,
    )


def maybe_flush_non_evtx_autorun(
    *,
    organization_id: int,
    system_id: int,
    processed_file_id: int,
    flush_deadline: float | None,
) -> str:
    """Debounce gate: reschedule or enqueue a pack run."""
    key = _debounce_cache_key(organization_id, system_id)
    state = cache.get(key)
    if not state:
        return "no_state"

    now = time.time()
    last_at = float(state.get("last_at") or now)
    first_at = float(state.get("first_at") or last_at)
    deadline = _flush_deadline(first_at, last_at)
    if flush_deadline is not None and flush_deadline + 0.25 < deadline:
        deadline = flush_deadline

    if now + 0.25 < deadline:
        from processor.tasks import run_non_evtx_detection_autorun

        countdown = max(0.0, deadline - now)
        task_id = _celery_task_id(organization_id, system_id)
        run_non_evtx_detection_autorun.apply_async(
            kwargs={
                "organization_id": organization_id,
                "system_id": system_id,
                "processed_file_id": state.get("processed_file_id") or processed_file_id,
                "flush_deadline": deadline,
            },
            countdown=countdown,
            task_id=task_id,
        )
        return "rescheduled"

    cache.delete(key)
    debounce_bucket = int(state.get("debounce_bucket") or int(first_at))
    pf_id = int(state.get("processed_file_id") or processed_file_id)
    status = enqueue_non_evtx_detection_autorun(
        organization_id=organization_id,
        system_id=system_id,
        processed_file_id=pf_id,
        debounce_bucket=debounce_bucket,
    )
    return status
