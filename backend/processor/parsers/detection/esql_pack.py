"""ES|QL platform-pack run: compile, skip failures, upsert Findings tagged engine=esql."""

from __future__ import annotations

import hashlib
import logging
import time
from typing import Any

import yaml
from django.utils import timezone

from processor.models import Detection, DetectionRun, Organization, System
from processor.parsers.base_parser import elasticsearch_client_from_settings
from processor.parsers.detection.finding_builder import build_detection_finding
from processor.parsers.detection.findings_es import (
    bulk_upsert_findings,
    ensure_findings_index_and_alias,
)
from processor.parsers.detection.rule_engine import TranslatedRule
from processor.parsers.detection.sigma_esql import (
    PLATFORM_PACK_SOURCE_REPO,
    compile_sigma_to_esql,
    execute_esql_query,
    hits_from_esql_response,
    inject_esql_tenant_scope,
    is_platform_pack_repo,
)
from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

logger = logging.getLogger(__name__)

PACK_RUN_HIT_CAP = 500


def select_platform_pack_rules() -> list[Detection]:
    """Enabled Sigma Detections in the reserved in-app platform pack."""
    return list(
        Detection.objects.filter(
            type="sigma",
            is_enabled=True,
            source_repo=PLATFORM_PACK_SOURCE_REPO,
        ).order_by("id")
    )


def host_index_has_data(es, *, index: str, case_name: str, system_name: str) -> bool:
    try:
        resp = es.count(
            index=index,
            body={
                "query": {
                    "bool": {
                        "must": [
                            {"term": {"case_name": case_name}},
                            {"term": {"system_name": system_name}},
                        ]
                    }
                }
            },
        )
        return int(resp.get("count") or 0) > 0
    except Exception:
        logger.debug("host_index_has_data failed index=%s", index, exc_info=True)
        return False


def _unique_run_key(organization_id: int, system_id: int) -> str:
    payload = f"esql-pack|{organization_id}|{system_id}|{time.time_ns()}"
    return hashlib.sha256(payload.encode()).hexdigest()


def enqueue_esql_pack_run(*, organization_id: int, system_id: int) -> DetectionRun:
    """Create a queued Detection run and dispatch Celery. Does not query ES."""
    from processor.tasks import run_esql_pack

    organization = Organization.objects.get(id=organization_id)
    system = System.objects.get(id=system_id, organization_id=organization_id)
    run = DetectionRun.objects.create(
        organization=organization,
        system=system,
        processed_file=None,
        status="queued",
        idempotency_key=_unique_run_key(organization_id, system_id),
    )
    run_esql_pack.delay(
        organization_id=organization_id,
        system_id=system_id,
        run_id=run.id,
    )
    return run


def _translated_for(detection: Detection, compile_result) -> TranslatedRule:
    level = "medium"
    try:
        data = yaml.safe_load(detection.content or "")
        if isinstance(data, dict) and data.get("level"):
            level = str(data["level"]).lower()
    except Exception:
        level = "medium"
    return TranslatedRule(
        rule_id=detection.stable_rule_id(),
        title=compile_result.title or detection.name,
        level=level,
        es_query={},
        logsource=compile_result.logsource or {},
    )


def run_esql_pack_for_host(
    *,
    organization_id: int,
    system_id: int,
    run_id: int | None = None,
) -> DetectionRun:
    organization = Organization.objects.get(id=organization_id)
    system = System.objects.select_related("organization").get(id=system_id)
    case_name = get_case_name_for_es(organization)
    system_name = get_system_name_for_es(system)

    if run_id is not None:
        run = DetectionRun.objects.get(
            id=run_id,
            organization_id=organization_id,
            system_id=system_id,
        )
        run.status = "running"
        run.started_at = timezone.now()
        run.save(update_fields=["status", "started_at"])
    else:
        run = DetectionRun.objects.create(
            organization=organization,
            system=system,
            processed_file=None,
            status="running",
            idempotency_key=_unique_run_key(organization_id, system_id),
            started_at=timezone.now(),
        )

    try:
        rules = select_platform_pack_rules()
        run.rules_total = len(rules)
        run.save(update_fields=["rules_total"])

        es = elasticsearch_client_from_settings()
        ensure_findings_index_and_alias(es)

        index_has_data: dict[str, bool] = {}
        all_findings: list[dict[str, Any]] = []
        completed = 0

        for detection in rules:
            completed += 1
            if not is_platform_pack_repo(detection.source_repo):
                run.rules_completed = completed
                run.save(update_fields=["rules_completed"])
                continue
            result = compile_sigma_to_esql(detection.content or "")
            if not result.valid or not result.esql or not result.index:
                logger.info("Skipping platform Detection %s: compile failed", detection.id)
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
                logger.info(
                    "Skipping platform Detection %s: no data on Host for index=%s",
                    detection.id,
                    result.index,
                )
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
                logger.warning("ES|QL pack query failed detection_id=%s: %s", detection.id, exc)
                run.rules_completed = completed
                run.save(update_fields=["rules_completed"])
                continue
            hits = hits_from_esql_response(
                raw if isinstance(raw, dict) else {},
                result.index,
            )
            translated = _translated_for(detection, result)
            for hit in hits:
                finding = build_detection_finding(
                    translated,
                    hit,
                    case_name=case_name,
                    system_name=system_name,
                    source_index=result.index,
                    rule_engine="esql",
                )
                all_findings.append(finding)
            run.rules_completed = completed
            run.findings_emitted = len(all_findings)
            run.save(update_fields=["rules_completed", "findings_emitted"])

        if all_findings:
            success, _fail = bulk_upsert_findings(es, all_findings)
            run.findings_emitted = success

        run.status = "completed"
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "completed_at", "findings_emitted", "rules_completed"])
        return run
    except Exception as exc:
        run.status = "failed"
        run.error = str(exc)
        run.completed_at = timezone.now()
        run.save(update_fields=["status", "error", "completed_at"])
        raise
