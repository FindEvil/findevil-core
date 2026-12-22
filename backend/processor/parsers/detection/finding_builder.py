"""Build OCSF 2004 Detection Finding documents from rule hits."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .findings_es import compute_finding_doc_id
from .rule_engine import TranslatedRule

DETAILS_MAX_LEN = 2048
API_DETAILS_MAX_LEN = 2048

SIGMA_LEVEL_TO_SEVERITY = {
    "informational": 1,
    "info": 1,
    "low": 2,
    "medium": 3,
    "med": 3,
    "high": 4,
    "critical": 5,
}


def sigma_level_to_severity_id(level: str) -> int:
    return SIGMA_LEVEL_TO_SEVERITY.get((level or "").lower(), 3)


def truncate_text(value: str, max_len: int = DETAILS_MAX_LEN) -> str:
    if len(value) <= max_len:
        return value
    return value[: max_len - 3] + "..."


def _extract_details(source: dict[str, Any]) -> str:
    script = source.get("script") or {}
    if isinstance(script, dict):
        content = script.get("script_content")
        if content:
            return truncate_text(str(content))
    message = source.get("message")
    if message:
        return truncate_text(str(message))
    return ""


def _build_extra_field_info(source: dict[str, Any]) -> str:
    parts: list[str] = []
    unmapped = source.get("unmapped") or {}
    if isinstance(unmapped, dict):
        for key in ("message_number", "message_total", "script_block_id"):
            if unmapped.get(key) is not None:
                label = key.replace("_", " ").title().replace(" ", "")
                parts.append(f"{label}: {unmapped[key]}")
    script = source.get("script") or {}
    if isinstance(script, dict) and script.get("uid"):
        parts.append(f"ScriptBlockId: {script['uid']}")
    return " | ".join(parts)


def build_detection_finding(
    translated: TranslatedRule,
    source_hit: dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    source_index: str = "evtx",
    rule_engine: str = "sigma",
) -> dict[str, Any]:
    """Build OCSF 2004 finding document from a matched EVTX hit."""
    source = source_hit.get("_source") or source_hit
    source_doc_id = source_hit.get("_id") or source.get("_id") or ""
    rule_id = translated["rule_id"]
    level = translated.get("level") or "medium"
    severity_id = sigma_level_to_severity_id(level)
    details = _extract_details(source)
    metadata = source.get("metadata") or {}
    device = source.get("device") or {}
    unmapped_src = source.get("unmapped") or {}
    script = source.get("script") or {}

    original_event_uid = metadata.get("original_event_uid") or unmapped_src.get("record_id") or ""
    event_code = metadata.get("event_code") or unmapped_src.get("event_id")
    channel = unmapped_src.get("channel") or metadata.get("log_name") or ""

    finding: dict[str, Any] = {
        "class_uid": 2004,
        "type_uid": 200401,
        "activity_id": 1,
        "category_uid": 2,
        "severity_id": severity_id,
        "status_id": 1,
        "is_alert": severity_id >= 4,
        "time": source.get("time") or 0,
        "case_name": case_name,
        "system_name": system_name,
        "type": "detection_finding",
        "device": {
            "name": device.get("name") or "",
            "type_id": device.get("type_id", 0),
        },
        "finding_info": {
            "uid": rule_id,
            "title": translated.get("title") or "Detection",
            "desc": details or f"Detection: {translated.get('title', '')}",
        },
        "message": f"Detection: {translated.get('title', '')}",
        "metadata": {
            "version": "1.7.0",
            "event_code": str(event_code) if event_code is not None else "",
            "log_name": metadata.get("log_name") or "",
            "original_event_uid": str(original_event_uid),
            "mapping_version": "1.0",
        },
        "resources": [
            {
                "name": str(original_event_uid),
                "role_id": 1,
                "type": "evtx_event",
                "uid": f"evtx/{source_doc_id}",
            }
        ],
        "unmapped": {
            "rule_engine": rule_engine,
            "engine": rule_engine,
            "rule_id": rule_id,
            "rule_level": level,
            "channel": channel,
            "event_id": int(event_code) if str(event_code).isdigit() else event_code,
            "record_id": str(original_event_uid),
            "details": details,
            "extra_field_info": _build_extra_field_info(source),
            "source_index": source_index,
            "source_doc_id": source_doc_id,
            "script_block_id": script.get("uid") or unmapped_src.get("script_block_id") or "",
        },
    }

    ts_ms = finding["time"]
    if ts_ms:
        finding["@timestamp"] = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).isoformat()
    else:
        finding["@timestamp"] = datetime.now(timezone.utc).isoformat()

    doc_id = compute_finding_doc_id(case_name, rule_id, source_index, source_doc_id)
    finding["_id"] = doc_id
    return finding


FINDING_KIND_STANDALONE = "standalone"
FINDING_KIND_CORRELATED = "correlated"
FINDING_KIND_SIGNAL = "signal"


def finding_kind_from_unmapped(unmapped: dict[str, Any]) -> str:
    """API finding_kind: standalone (default), correlated, or signal."""
    raw = str(unmapped.get("finding_kind") or "").strip().lower()
    if raw in (FINDING_KIND_CORRELATED, FINDING_KIND_SIGNAL):
        return raw
    return FINDING_KIND_STANDALONE


def signal_ids_from_finding_unmapped(unmapped: dict[str, Any]) -> list[str]:
    ids = unmapped.get("signal_ids") or []
    if not isinstance(ids, list):
        return []
    return sorted({str(s).strip() for s in ids if s is not None and str(s).strip()})


def signal_to_api_summary(signal_doc: dict[str, Any], signal_id: str) -> dict[str, Any]:
    """Serialize a Signal for analyst APIs (opt-in list or correlated finding detail)."""
    ts = signal_doc.get("@timestamp") or signal_doc.get("time")
    entities = signal_doc.get("entities")
    if not isinstance(entities, dict):
        entities = None
    attack_tags = signal_doc.get("attack_tags")
    if not isinstance(attack_tags, list):
        attack_tags = []
    return {
        "id": signal_id,
        "time": ts,
        "rule_id": str(signal_doc.get("rule_id") or ""),
        "rule_title": str(signal_doc.get("rule_title") or ""),
        "rule_level": str(signal_doc.get("rule_level") or "medium"),
        "severity_id": signal_doc.get("severity_id"),
        "system_name": str(signal_doc.get("system_name") or ""),
        "source_index": str(signal_doc.get("source_index") or ""),
        "source_doc_id": str(signal_doc.get("source_doc_id") or ""),
        "rule_engine": str(signal_doc.get("rule_engine") or "") or None,
        "entities": entities,
        "attack_tags": [str(t) for t in attack_tags if t],
        "correlated_finding_id": signal_doc.get("correlated_finding_id"),
        "detection_run_id": signal_doc.get("detection_run_id"),
    }


def finding_to_api_summary(finding_doc: dict[str, Any], finding_id: str) -> dict[str, Any]:
    """Serialize finding for list API (truncated details)."""
    unmapped = finding_doc.get("unmapped") or {}
    finding_info = finding_doc.get("finding_info") or {}
    metadata = finding_doc.get("metadata") or {}
    device = finding_doc.get("device") or {}
    ts = finding_doc.get("@timestamp") or finding_doc.get("time")

    product = metadata.get("product") if isinstance(metadata.get("product"), dict) else {}
    engine = str(unmapped.get("rule_engine") or unmapped.get("engine") or "")
    channel = unmapped.get("channel") or metadata.get("log_name") or ""
    if engine == "sentinelone" and not channel:
        channel = "sentinelone"

    finding_kind = finding_kind_from_unmapped(unmapped if isinstance(unmapped, dict) else {})
    summary = {
        "id": finding_id,
        "finding_kind": finding_kind,
        "time": ts,
        "rule_title": finding_info.get("title") or "",
        "rule_id": unmapped.get("rule_id") or finding_info.get("uid") or "",
        "level": unmapped.get("rule_level") or "medium",
        "computer": device.get("name") or "",
        "channel": channel,
        "event_id": str(metadata.get("event_code") or unmapped.get("event_id") or ""),
        "record_id": str(unmapped.get("record_id") or metadata.get("original_event_uid") or ""),
        "system_name": finding_doc.get("system_name") or "",
        "severity_id": finding_doc.get("severity_id"),
        "engine": engine or None,
        "product_name": product.get("name") or None,
        "system_linked": unmapped.get("system_linked"),
        "source": {
            "index": unmapped.get("source_index") or "evtx",
            "doc_id": unmapped.get("source_doc_id") or "",
        },
    }
    # SentinelOne threat-file fetch (#470) needs vendor ids on the finding payload.
    if engine == "sentinelone":
        summary["vendor_id"] = str(unmapped.get("vendor_id") or finding_info.get("uid") or "")
        summary["item_kind"] = str(unmapped.get("item_kind") or channel or "")
        summary["file_path"] = str(unmapped.get("file_path") or "")
        summary["edr_agent_id"] = str(unmapped.get("edr_agent_id") or "")
    if finding_kind == FINDING_KIND_CORRELATED:
        summary["signal_ids"] = signal_ids_from_finding_unmapped(
            unmapped if isinstance(unmapped, dict) else {}
        )
        summary["contributing_signals"] = []
    return summary


def attach_contributing_signals(
    es: Any,
    *,
    case_name: str,
    summaries: list[dict[str, Any]],
) -> None:
    """Hydrate contributing_signals on correlated finding API summaries in place."""
    if not summaries or not case_name:
        return
    signal_ids: list[str] = []
    for summary in summaries:
        if summary.get("finding_kind") != FINDING_KIND_CORRELATED:
            continue
        signal_ids.extend(summary.get("signal_ids") or [])
    if not signal_ids:
        return
    from processor.parsers.detection.signals_es import fetch_signals_by_ids

    by_id = fetch_signals_by_ids(es, case_name=case_name, signal_ids=signal_ids)
    for summary in summaries:
        if summary.get("finding_kind") != FINDING_KIND_CORRELATED:
            continue
        ordered = summary.get("signal_ids") or []
        summary["contributing_signals"] = [
            signal_to_api_summary(by_id[sid], sid) for sid in ordered if sid in by_id
        ]


def lookup_detection_for_rule_id(rule_id: str) -> dict[str, Any] | None:
    """Return a slim catalog rule payload for finding detail, or None."""
    if not rule_id or not str(rule_id).strip():
        return None
    rid = str(rule_id).strip()
    from processor.models import Detection

    detection = Detection.objects.filter(type="sigma", content__contains=f"id: {rid}").first()
    if detection is None:
        detection = Detection.objects.filter(type="sigma", content__contains=f"id: '{rid}'").first()
    if detection is None and rid.isdigit():
        detection = Detection.objects.filter(pk=int(rid)).first()
    if detection is None:
        return None
    return {
        "id": detection.id,
        "name": detection.name,
        "type": detection.type,
        "is_enabled": detection.is_enabled,
        "content": detection.content,
    }
