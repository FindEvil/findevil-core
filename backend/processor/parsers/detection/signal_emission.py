"""Signal-tier emission for non-EVTX autorun (SC-1 seam; SC-2 signals-v1 storage)."""

from __future__ import annotations

import logging
from typing import Any

import yaml
from elasticsearch import Elasticsearch

from processor.parsers.detection.finding_builder import sigma_level_to_severity_id
from processor.parsers.detection.findings_es import compute_finding_doc_id
from processor.parsers.detection.rule_engine import TranslatedRule
from processor.parsers.detection.signal_entity_extraction import extract_signal_entities
from processor.parsers.detection.signals_es import (
    apply_signal_retention_for_host,
    bulk_upsert_signals,
)

logger = logging.getLogger(__name__)


def sigma_attack_tags_from_content(content: str | None) -> list[str]:
    """Return MITRE ATT&CK tags from Sigma rule YAML (attack.*)."""
    if not content:
        return []
    try:
        data = yaml.safe_load(content)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    tags = data.get("tags") or []
    if not isinstance(tags, list):
        return []
    attack: list[str] = []
    for raw in tags:
        tag = str(raw).strip()
        if tag.lower().startswith("attack."):
            attack.append(tag)
    return sorted(dict.fromkeys(attack))


def build_detection_signal(
    translated: TranslatedRule,
    source_hit: dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    source_index: str,
    organization_id: int | None = None,
    rule_engine: str = "esql",
    detection_run_id: int | None = None,
    rule_content: str | None = None,
) -> dict[str, Any]:
    """Build a lightweight Signal document from an ES|QL hit (not an OCSF Finding)."""
    source = source_hit.get("_source") or source_hit
    source_doc_id = source_hit.get("_id") or source.get("_id") or ""
    rule_id = translated["rule_id"]
    level = translated.get("level") or "medium"
    signal_id = compute_finding_doc_id(case_name, rule_id, source_index, source_doc_id)
    entities = extract_signal_entities(source if isinstance(source, dict) else {})
    attack_tags = sigma_attack_tags_from_content(rule_content)
    doc: dict[str, Any] = {
        "signal_id": signal_id,
        "tier": "signal",
        "case_name": case_name,
        "system_name": system_name,
        "time": source.get("time") or 0,
        "rule_id": rule_id,
        "rule_title": translated.get("title") or "Detection",
        "rule_level": level,
        "severity_id": sigma_level_to_severity_id(level),
        "source_index": source_index,
        "source_doc_id": source_doc_id,
        "rule_engine": rule_engine,
        "detection_run_id": detection_run_id,
        "correlated_finding_id": None,
    }
    if organization_id is not None:
        doc["organization"] = int(organization_id)
    if entities:
        doc["entities"] = entities
    if attack_tags:
        doc["attack_tags"] = attack_tags
    return doc


def emit_detection_signals(
    es: Elasticsearch,
    signals: list[dict[str, Any]],
    *,
    detection_run_id: int | None = None,
) -> int:
    """Route Signal-tier hits through the emission seam; never writes findings."""
    if not signals:
        return 0
    if detection_run_id is not None:
        for doc in signals:
            if doc.get("detection_run_id") is None:
                doc["detection_run_id"] = detection_run_id
    success, failed = bulk_upsert_signals(es, signals)
    if failed:
        logger.warning("bulk_upsert_signals completed with %s error(s)", failed)

    scopes: set[tuple[str, str]] = set()
    for doc in signals:
        case_name = str(doc.get("case_name") or "")
        system_name = str(doc.get("system_name") or "")
        if case_name and system_name:
            scopes.add((case_name, system_name))
    for case_name, system_name in scopes:
        apply_signal_retention_for_host(es, case_name=case_name, system_name=system_name)

    return success