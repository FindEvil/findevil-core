"""Post-autorun signal correlation: promote signal groups to Correlated Findings."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from django.conf import settings
from django.core.cache import cache

from processor.parsers.detection.correlation_rules import (
    DeclarativeCorrelationRule,
    load_declarative_correlation_rules,
)
from processor.parsers.detection.findings_es import (
    bulk_upsert_findings,
    ensure_findings_index_and_alias,
)
from processor.parsers.detection.signals_es import (
    bulk_update_signal_correlation_links,
    list_signals_for_host,
)
from processor.parsers.detection.finding_builder import sigma_level_to_severity_id
from processor.parsers.document_id import hashed_document_id
from processor.user_artifacts import get_case_name_for_es, get_system_name_for_es

logger = logging.getLogger(__name__)

ENTITY_FIELDS = (
    "file_path",
    "process_path",
    "user_account",
    "ip_address",
    "file_hash",
    "process_name",
)

_MULTI_SIGNAL_RULE_ID = "multi_signal_threshold"
_CORRELATION_DEBOUNCE_PREFIX = "signal_correlation_debounce:v1"
_CORRELATION_SCHEMA_VERSION = "1"

THRESHOLD_PROMOTION_TITLE = "Correlated signals on shared entity"


@dataclass
class SignalCluster:
    entity_field: str
    entity_value: str
    signals: tuple[dict[str, Any], ...]

    @property
    def rule_ids(self) -> set[str]:
        return {str(s.get("rule_id") or "") for s in self.signals if s.get("rule_id")}

    def times_ms(self) -> list[int]:
        return [int(s.get("time") or 0) for s in self.signals]


def correlation_window_minutes() -> int:
    return max(1, int(getattr(settings, "SIGNAL_CORRELATION_WINDOW_MINUTES", 30)))


def correlation_window_ms() -> int:
    return correlation_window_minutes() * 60 * 1000


def correlation_multi_signal_threshold() -> int:
    return max(2, int(getattr(settings, "SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD", 3)))


def correlation_debounce_seconds() -> int:
    return max(0, int(getattr(settings, "SIGNAL_CORRELATION_DEBOUNCE_SECONDS", 30)))


def compute_correlated_finding_doc_id(
    *,
    case_name: str,
    system_name: str,
    promotion_rule_id: str,
    entity_field: str,
    entity_value: str,
) -> str:
    return hashed_document_id(
        "correlated_finding",
        _CORRELATION_SCHEMA_VERSION,
        case_name,
        system_name,
        promotion_rule_id,
        entity_field,
        entity_value,
    )


def _debounce_cache_key(organization_id: int, system_id: int) -> str:
    return f"{_CORRELATION_DEBOUNCE_PREFIX}:{organization_id}:{system_id}"


def _celery_correlation_task_id(organization_id: int, system_id: int) -> str:
    return f"signal-correlation-{organization_id}-{system_id}"


def schedule_signal_correlation_after_autorun(
    *,
    organization_id: int,
    system_id: int,
    detection_run_id: int,
) -> None:
    """Debounce correlation on the detections queue after non-EVTX autorun completes."""
    from processor.tasks import run_signal_correlation_for_host

    debounce = correlation_debounce_seconds()
    now = time.time()
    key = _debounce_cache_key(organization_id, system_id)
    state = cache.get(key) or {}
    if not state:
        state = {"first_at": now}
    state["last_at"] = now
    state["detection_run_id"] = detection_run_id
    cache.set(key, state, timeout=debounce + 300)

    countdown = float(debounce) if debounce else 0.0
    task_id = _celery_correlation_task_id(organization_id, system_id)
    try:
        run_signal_correlation_for_host.apply_async(
            kwargs={
                "organization_id": organization_id,
                "system_id": system_id,
                "detection_run_id": detection_run_id,
                "flush_deadline": now + countdown,
            },
            countdown=countdown,
            task_id=task_id,
        )
    except Exception:
        logger.exception(
            "Failed to schedule signal correlation org=%s system=%s run=%s",
            organization_id,
            system_id,
            detection_run_id,
        )


def maybe_flush_signal_correlation(
    *,
    organization_id: int,
    system_id: int,
    detection_run_id: int,
    flush_deadline: float | None,
) -> str:
    key = _debounce_cache_key(organization_id, system_id)
    state = cache.get(key)
    if not state:
        return "no_state"

    now = time.time()
    last_at = float(state.get("last_at") or now)
    first_at = float(state.get("first_at") or last_at)
    deadline = last_at + correlation_debounce_seconds()
    run_id = int(state.get("detection_run_id") or detection_run_id)

    if flush_deadline is not None and flush_deadline + 0.25 < deadline:
        deadline = flush_deadline

    if correlation_debounce_seconds() and now + 0.25 < deadline:
        from processor.tasks import run_signal_correlation_for_host

        countdown = max(0.0, deadline - now)
        task_id = _celery_correlation_task_id(organization_id, system_id)
        run_signal_correlation_for_host.apply_async(
            kwargs={
                "organization_id": organization_id,
                "system_id": system_id,
                "detection_run_id": run_id,
                "flush_deadline": deadline,
            },
            countdown=countdown,
            task_id=task_id,
        )
        return "rescheduled"

    cache.delete(key)
    return "ready"


def _union_find_clusters(signals: list[dict[str, Any]], window_ms: int) -> list[list[dict[str, Any]]]:
    if not signals:
        return []
    ordered = sorted(signals, key=lambda s: (int(s.get("time") or 0), str(s.get("signal_id") or "")))
    n = len(ordered)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        ri, rj = find(i), find(j)
        if ri != rj:
            parent[rj] = ri

    times = [int(s.get("time") or 0) for s in ordered]
    for i in range(n):
        for j in range(i + 1, n):
            if abs(times[i] - times[j]) <= window_ms:
                union(i, j)

    buckets: dict[int, list[dict[str, Any]]] = {}
    for idx, sig in enumerate(ordered):
        root = find(idx)
        buckets.setdefault(root, []).append(sig)
    return list(buckets.values())


def _build_entity_groups(signals: list[dict[str, Any]], window_ms: int) -> list[SignalCluster]:
    by_entity: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for sig in signals:
        entities = sig.get("entities") if isinstance(sig.get("entities"), dict) else {}
        for field in ENTITY_FIELDS:
            value = str(entities.get(field) or "").strip()
            if not value:
                continue
            by_entity.setdefault((field, value), []).append(sig)

    clusters: list[SignalCluster] = []
    for (field, value), group in by_entity.items():
        for chunk in _union_find_clusters(group, window_ms):
            if len(chunk) >= 2:
                clusters.append(
                    SignalCluster(entity_field=field, entity_value=value, signals=tuple(chunk))
                )
    return clusters


def _match_declarative_rule(
    rule: DeclarativeCorrelationRule,
    cluster: SignalCluster,
) -> bool:
    if rule.entity != cluster.entity_field:
        return False
    required = set(rule.require_rule_ids)
    if not required.issubset(cluster.rule_ids):
        return False
    times = cluster.times_ms()
    if not times:
        return False
    span = max(times) - min(times)
    return span <= rule.time_window_ms()


def _derive_severity_id(
    cluster: SignalCluster,
    *,
    override: int | None = None,
) -> int:
    if override is not None:
        return max(1, min(5, int(override)))
    best = 1
    for sig in cluster.signals:
        try:
            sev = int(sig.get("severity_id") or 0)
        except (TypeError, ValueError):
            sev = sigma_level_to_severity_id(str(sig.get("rule_level") or "medium"))
        best = max(best, sev)
    return best


def _build_correlated_finding(
    cluster: SignalCluster,
    *,
    case_name: str,
    system_name: str,
    organization_id: int | None,
    promotion_rule_id: str,
    title: str,
    severity_id: int,
    detection_run_id: int | None,
) -> dict[str, Any]:
    signal_ids = sorted({str(s.get("signal_id") or "") for s in cluster.signals if s.get("signal_id")})
    rule_ids = sorted(cluster.rule_ids)
    times = [t for t in cluster.times_ms() if t]
    first_seen = min(times) if times else 0
    last_seen = max(times) if times else 0
    doc_id = compute_correlated_finding_doc_id(
        case_name=case_name,
        system_name=system_name,
        promotion_rule_id=promotion_rule_id,
        entity_field=cluster.entity_field,
        entity_value=cluster.entity_value,
    )
    entities_snapshot = {
        cluster.entity_field: cluster.entity_value,
    }
    finding: dict[str, Any] = {
        "_id": doc_id,
        "class_uid": 2004,
        "type_uid": 200401,
        "activity_id": 1,
        "category_uid": 2,
        "severity_id": severity_id,
        "status_id": 1,
        "is_alert": severity_id >= 4,
        "time": last_seen,
        "case_name": case_name,
        "system_name": system_name,
        "type": "detection_finding",
        "device": {"name": system_name, "type_id": 0},
        "finding_info": {
            "uid": promotion_rule_id,
            "title": title,
            "desc": (
                f"Correlated {len(signal_ids)} signal(s) across {len(rule_ids)} rule(s) "
                f"on {cluster.entity_field}={cluster.entity_value}"
            ),
        },
        "message": title,
        "metadata": {
            "version": "1.7.0",
            "mapping_version": "1.0",
        },
        "resources": [],
        "unmapped": {
            "finding_kind": "correlated",
            "correlation_rule_id": promotion_rule_id,
            "signal_ids": signal_ids,
            "correlation_signal_rule_ids": rule_ids,
            "correlation_entity": entities_snapshot,
            "correlation_entity_field": cluster.entity_field,
            "correlation_entity_value": cluster.entity_value,
            "correlation_first_seen": first_seen,
            "correlation_last_seen": last_seen,
            "rule_engine": "correlation",
            "engine": "correlation",
            "detection_run_id": detection_run_id,
        },
    }
    if organization_id is not None:
        finding["organization"] = int(organization_id)
    if last_seen:
        finding["@timestamp"] = datetime.fromtimestamp(
            last_seen / 1000.0, tz=timezone.utc
        ).isoformat()
    else:
        finding["@timestamp"] = datetime.now(timezone.utc).isoformat()
    return finding


def evaluate_clusters_for_promotion(
    clusters: list[SignalCluster],
    declarative_rules: tuple[DeclarativeCorrelationRule, ...] | None = None,
) -> list[tuple[SignalCluster, str, str, int | None]]:
    """Return (cluster, promotion_rule_id, title, severity_override) for each promoted group."""
    rules = declarative_rules if declarative_rules is not None else load_declarative_correlation_rules()
    threshold = correlation_multi_signal_threshold()
    promoted: list[tuple[SignalCluster, str, str, int | None]] = []
    seen: set[tuple[str, str, str]] = set()

    for cluster in clusters:
        key_base = (cluster.entity_field, cluster.entity_value)
        matched_declarative = False
        for rule in rules:
            if not _match_declarative_rule(rule, cluster):
                continue
            dedupe = (*key_base, rule.rule_id)
            if dedupe in seen:
                matched_declarative = True
                break
            seen.add(dedupe)
            promoted.append((cluster, rule.rule_id, rule.title, rule.severity_id))
            matched_declarative = True
            break
        if matched_declarative:
            continue
        if len(cluster.rule_ids) < threshold:
            continue
        dedupe = (*key_base, _MULTI_SIGNAL_RULE_ID)
        if dedupe in seen:
            continue
        seen.add(dedupe)
        promoted.append((cluster, _MULTI_SIGNAL_RULE_ID, THRESHOLD_PROMOTION_TITLE, None))
    return promoted


def run_signal_correlation_for_host_scope(
    *,
    organization_id: int,
    system_id: int,
    detection_run_id: int | None = None,
) -> dict[str, Any]:
    from processor.models import Organization, System
    from processor.parsers.base_parser import elasticsearch_client_from_settings

    organization = Organization.objects.get(id=organization_id)
    system = System.objects.select_related("organization").get(id=system_id)
    case_name = get_case_name_for_es(organization)
    system_name = get_system_name_for_es(system)

    es = elasticsearch_client_from_settings()
    ensure_findings_index_and_alias(es)
    signals = list_signals_for_host(es, case_name=case_name, system_name=system_name)
    if not signals:
        return {"promoted": 0, "signals_linked": 0, "clusters": 0}

    window_ms = correlation_window_ms()
    clusters = _build_entity_groups(signals, window_ms)
    promotions = evaluate_clusters_for_promotion(clusters)

    findings_to_upsert: list[dict[str, Any]] = []
    signal_links: dict[str, str] = {}

    for cluster, promotion_rule_id, title, severity_override in promotions:
        severity_id = _derive_severity_id(cluster, override=severity_override)
        finding = _build_correlated_finding(
            cluster,
            case_name=case_name,
            system_name=system_name,
            organization_id=organization_id,
            promotion_rule_id=promotion_rule_id,
            title=title,
            severity_id=severity_id,
            detection_run_id=detection_run_id,
        )
        doc_id = str(finding["_id"])
        findings_to_upsert.append(finding)
        for sig in cluster.signals:
            sid = str(sig.get("signal_id") or "")
            if sid:
                signal_links[sid] = doc_id

    promoted_count = 0
    if findings_to_upsert:
        promoted_count, _err = bulk_upsert_findings(es, findings_to_upsert)

    linked = 0
    if signal_links:
        linked = bulk_update_signal_correlation_links(es, signal_links)

    return {
        "promoted": promoted_count,
        "signals_linked": linked,
        "clusters": len(clusters),
        "case_name": case_name,
        "system_name": system_name,
    }