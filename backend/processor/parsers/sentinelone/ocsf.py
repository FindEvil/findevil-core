"""Map SentinelOne threats, alerts, and activities to OCSF Detection Finding (2004)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from ..document_id import hashed_document_id

OCSF_VERSION = "1.7.0"
ARTIFACT_TYPE = "sentinelone"
PRODUCT_NAME = "SentinelOne"
SOURCE_INDEX = "findings"

# OCSF Detection Finding Create
CLASS_UID = 2004
CATEGORY_UID = 2
ACTIVITY_ID = 1
TYPE_UID = 200401

_CONFIDENCE_TO_SEVERITY = {
    "critical": 5,
    "malicious": 5,
    "high": 4,
    "suspicious": 3,
    "medium": 3,
    "low": 2,
    "info": 1,
    "informational": 1,
    "n/a": 1,
    "unknown": 0,
}

_SEVERITY_TO_LEVEL = {
    0: "informational",
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}


def compute_sentinelone_finding_doc_id(case_name: str, kind: str, vendor_id: str) -> str:
    """Stable ES _id from org case_name + SentinelOne item id (AC 16)."""
    return hashed_document_id(case_name, "sentinelone", kind, vendor_id)


def _parse_time_ms(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, (int, float)):
        # Heuristic: seconds vs ms
        n = int(value)
        return n if n > 10_000_000_000 else n * 1000
    text = str(value).strip()
    if not text:
        return 0
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp() * 1000)


def _severity_id_from_text(*candidates: Any) -> int:
    for raw in candidates:
        if raw is None:
            continue
        key = str(raw).strip().lower()
        if key in _CONFIDENCE_TO_SEVERITY:
            return _CONFIDENCE_TO_SEVERITY[key]
        if key.isdigit():
            n = int(key)
            if 0 <= n <= 5:
                return n
    return 3


def _normalize_status_token(value: Any) -> str:
    """Lowercase and collapse spaces/hyphens so vendor enums compare as tokens."""
    text = str(value).strip().lower().replace("-", "_")
    return "_".join(text.split())


def _status_id_from_text(*candidates: Any) -> int:
    """
    OCSF Finding status_id: 0 Unknown, 1 New, 2 In Progress, 3 Suppressed, 4 Resolved.

    Match normalized tokens exactly. Negative / open forms (unresolved,
    not_mitigated) are checked before resolved/mitigated so a substring of
    "resolved" inside "unresolved" cannot close an open finding.
    """
    tokens = [
        _normalize_status_token(raw)
        for raw in candidates
        if raw is not None and str(raw).strip()
    ]
    if not tokens:
        return 1

    open_tokens = {
        "unresolved",
        "not_mitigated",
        "in_progress",
        "active",
        "open",
        "pending",
    }
    suppressed_tokens = {
        "suppressed",
        "suppress",
        "false_positive",
        "benign",
    }
    resolved_tokens = {"resolved", "mitigated", "closed", "done"}

    if any(token in open_tokens for token in tokens):
        return 2
    if any(token in suppressed_tokens for token in tokens):
        return 3
    if any(token in resolved_tokens for token in tokens):
        return 4
    if any(token == "unknown" for token in tokens):
        return 0
    return 1


def _file_name(path: str) -> str:
    if not path:
        return ""
    normalized = path.replace("\\", "/")
    return normalized.rsplit("/", 1)[-1]


def _hashes_object(md5: str = "", sha1: str = "", sha256: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if md5:
        out["md5"] = md5
    if sha1:
        out["sha1"] = sha1
    if sha256:
        out["sha256"] = sha256
    return out


def _base_finding(
    *,
    case_name: str,
    system_name: str,
    vendor_id: str,
    kind: str,
    title: str,
    desc: str,
    time_ms: int,
    severity_id: int,
    status_id: int,
    device_name: str,
    agent_id: str,
    agent_uuid: str,
    system_linked: bool,
    file_path: str = "",
    hashes: Optional[dict[str, str]] = None,
    analytic_name: str = "",
    extra_unmapped: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    hashes = hashes or {}
    level = _SEVERITY_TO_LEVEL.get(severity_id, "medium")
    finding_uid = str(vendor_id)
    resources: list[dict[str, Any]] = []
    evidences: list[dict[str, Any]] = []
    file_obj: dict[str, Any] = {}
    if file_path:
        file_obj = {
            "path": file_path,
            "name": _file_name(file_path),
            "type_id": 1,
        }
        if hashes:
            file_obj["hashes"] = hashes
        resources.append(
            {
                "name": file_path,
                "role_id": 1,
                "type": "file",
                "uid": f"sentinelone/{kind}/{vendor_id}/file",
            }
        )
        evidences.append({"file": dict(file_obj)})

    finding_info: dict[str, Any] = {
        "uid": finding_uid,
        "title": title or f"SentinelOne {kind}",
        "desc": desc or title or "",
        "created_time": time_ms or None,
        "modified_time": time_ms or None,
    }
    if analytic_name:
        finding_info["analytic"] = {"name": analytic_name, "type": "Rule"}

    # Drop None-ish optional times for cleaner docs
    finding_info = {k: v for k, v in finding_info.items() if v is not None}

    unmapped: dict[str, Any] = {
        "rule_engine": "sentinelone",
        "engine": "sentinelone",
        "rule_id": finding_uid,
        "rule_level": level,
        "channel": kind,
        "event_id": None,
        "record_id": finding_uid,
        "details": desc or title or "",
        "extra_field_info": "",
        "source_index": SOURCE_INDEX,
        "source_doc_id": "",
        "script_block_id": "",
        "artifact_type": ARTIFACT_TYPE,
        "item_kind": kind,
        "vendor_id": finding_uid,
        "edr_agent_id": agent_id or "",
        "edr_agent_uuid": agent_uuid or "",
        "system_linked": bool(system_linked),
    }
    if extra_unmapped:
        unmapped.update(extra_unmapped)

    doc: dict[str, Any] = {
        "class_uid": CLASS_UID,
        "type_uid": TYPE_UID,
        "activity_id": ACTIVITY_ID,
        "category_uid": CATEGORY_UID,
        "severity_id": severity_id,
        "status_id": status_id,
        "is_alert": severity_id >= 4,
        "time": time_ms or 0,
        "case_name": case_name,
        "system_name": system_name or "",
        "type": "detection_finding",
        "message": f"SentinelOne {kind}: {title}",
        "device": {
            "name": device_name or system_name or "unknown",
            "type_id": 0,
        },
        "finding_info": finding_info,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": PRODUCT_NAME,
                "vendor_name": PRODUCT_NAME,
            },
            "mapping_version": "1.0",
            "original_event_uid": finding_uid,
        },
        "resources": resources,
        "evidences": evidences,
        "unmapped": unmapped,
    }
    if file_obj:
        doc["file"] = file_obj

    if time_ms:
        doc["@timestamp"] = datetime.fromtimestamp(time_ms / 1000.0, tz=timezone.utc).isoformat()
    else:
        doc["@timestamp"] = datetime.now(timezone.utc).isoformat()

    doc["_id"] = compute_sentinelone_finding_doc_id(case_name, kind, finding_uid)
    return doc


def _agent_bits(payload: dict[str, Any]) -> tuple[str, str, str]:
    """Return (agent_id, agent_uuid, computer_name) from threat/alert shapes."""
    for key in ("agentDetectionInfo", "agentRealtimeInfo", "agent"):
        block = payload.get(key)
        if isinstance(block, dict):
            agent_id = str(
                block.get("agentId") or block.get("id") or block.get("agent_id") or ""
            ).strip()
            agent_uuid = str(
                block.get("agentUuid") or block.get("uuid") or block.get("agent_uuid") or ""
            ).strip()
            name = str(
                block.get("name")
                or block.get("agentComputerName")
                or block.get("computerName")
                or ""
            ).strip()
            if agent_id or agent_uuid or name:
                return agent_id, agent_uuid, name
    agent_id = str(payload.get("agentId") or payload.get("agent_id") or "").strip()
    agent_uuid = str(payload.get("agentUuid") or payload.get("agent_uuid") or "").strip()
    name = str(
        payload.get("computerName") or payload.get("agentComputerName") or ""
    ).strip()
    return agent_id, agent_uuid, name


def build_sentinelone_threat_finding(
    threat: dict[str, Any],
    *,
    case_name: str,
    system_name: str = "",
    system_linked: bool = False,
) -> dict[str, Any]:
    """Build an OCSF Detection Finding from a SentinelOne threat record."""
    vendor_id = str(threat.get("id") or "").strip()
    info = threat.get("threatInfo") if isinstance(threat.get("threatInfo"), dict) else {}
    agent_id, agent_uuid, computer = _agent_bits(threat)
    title = str(info.get("threatName") or info.get("detectionName") or "SentinelOne threat")
    classification = str(info.get("classification") or "")
    confidence = info.get("confidenceLevel") or info.get("confidence")
    severity_id = _severity_id_from_text(confidence, info.get("severity"), classification)
    status_id = _status_id_from_text(
        info.get("incidentStatus"),
        info.get("mitigationStatus"),
        info.get("analystVerdict"),
    )
    time_ms = _parse_time_ms(
        info.get("identifiedAt") or info.get("createdAt") or info.get("updatedAt")
    )
    file_path = str(info.get("filePath") or info.get("filePathName") or "")
    hashes = _hashes_object(
        md5=str(info.get("md5") or ""),
        sha1=str(info.get("sha1") or ""),
        sha256=str(info.get("sha256") or ""),
    )
    desc_parts = [p for p in (classification, title, file_path) if p]
    desc = " | ".join(desc_parts)
    return _base_finding(
        case_name=case_name,
        system_name=system_name or computer,
        vendor_id=vendor_id,
        kind="threat",
        title=title,
        desc=desc,
        time_ms=time_ms,
        severity_id=severity_id,
        status_id=status_id,
        device_name=computer or system_name,
        agent_id=agent_id,
        agent_uuid=agent_uuid,
        system_linked=system_linked,
        file_path=file_path,
        hashes=hashes,
        analytic_name=classification or title,
        extra_unmapped={
            "classification": classification,
            "confidence_level": str(confidence or ""),
            "mitigation_status": str(info.get("mitigationStatus") or ""),
            "analyst_verdict": str(info.get("analystVerdict") or ""),
            "incident_status": str(info.get("incidentStatus") or ""),
            "file_path": file_path,
        },
    )


def build_sentinelone_alert_finding(
    alert: dict[str, Any],
    *,
    case_name: str,
    system_name: str = "",
    system_linked: bool = False,
) -> dict[str, Any]:
    """Build an OCSF Detection Finding from a SentinelOne alert (REST or GraphQL)."""
    vendor_id = str(
        alert.get("id") or alert.get("alertId") or alert.get("uid") or ""
    ).strip()
    agent_id, agent_uuid, computer = _agent_bits(alert)
    title = str(
        alert.get("name")
        or alert.get("title")
        or alert.get("ruleName")
        or alert.get("detectionName")
        or "SentinelOne alert"
    )
    severity_id = _severity_id_from_text(
        alert.get("severity"),
        alert.get("severityName"),
        alert.get("confidenceLevel"),
    )
    status_id = _status_id_from_text(alert.get("status"), alert.get("alertStatus"))
    time_ms = _parse_time_ms(
        alert.get("detectedAt")
        or alert.get("createdAt")
        or alert.get("updatedAt")
        or alert.get("time")
    )
    file_path = ""
    hashes: dict[str, str] = {}
    process = alert.get("process") if isinstance(alert.get("process"), dict) else {}
    file_block = alert.get("file") if isinstance(alert.get("file"), dict) else {}
    if file_block:
        file_path = str(file_block.get("path") or file_block.get("filePath") or "")
        hashes = _hashes_object(
            md5=str(file_block.get("md5") or ""),
            sha1=str(file_block.get("sha1") or ""),
            sha256=str(file_block.get("sha256") or ""),
        )
    if not file_path and process:
        file_path = str(process.get("filePath") or process.get("path") or "")
    rule_name = str(alert.get("ruleName") or alert.get("analyticName") or title)
    desc = str(alert.get("description") or alert.get("detail") or title)
    source = str(alert.get("_source") or alert.get("source") or "alert")
    return _base_finding(
        case_name=case_name,
        system_name=system_name or computer,
        vendor_id=vendor_id,
        kind="alert",
        title=title,
        desc=desc,
        time_ms=time_ms,
        severity_id=severity_id,
        status_id=status_id,
        device_name=computer or system_name,
        agent_id=agent_id,
        agent_uuid=agent_uuid,
        system_linked=system_linked,
        file_path=file_path,
        hashes=hashes,
        analytic_name=rule_name,
        extra_unmapped={
            "alert_source": source,
            "rule_name": rule_name,
            "file_path": file_path,
        },
    )


def build_sentinelone_activity_finding(
    activity: dict[str, Any],
    *,
    case_name: str,
    system_name: str = "",
    system_linked: bool = False,
    activity_type_name: str = "",
) -> dict[str, Any]:
    """
    Build an OCSF Detection Finding from a SentinelOne activity log row.

    Titles use the mapped activity type name (or a generic label). Vendor
    primary/secondary description text is not copied into the document — those
    fields can contain usernames and IPs and must not be logged or indexed.
    """
    vendor_id = str(
        activity.get("activityUuid") or activity.get("id") or ""
    ).strip()
    agent_id = str(activity.get("agentId") or activity.get("agent_id") or "").strip()
    agent_uuid = str(
        activity.get("agentUuid") or activity.get("agent_uuid") or ""
    ).strip()
    computer = str(
        activity.get("computerName")
        or activity.get("agentComputerName")
        or activity.get("agentName")
        or ""
    ).strip()
    raw_type = activity.get("activityType")
    try:
        type_id = int(raw_type) if raw_type is not None and str(raw_type).strip() else None
    except (TypeError, ValueError):
        type_id = None
    type_label = (activity_type_name or "").strip()
    if not type_label and type_id is not None:
        type_label = f"Activity type {type_id}"
    if not type_label:
        type_label = "SentinelOne activity"
    title = type_label
    threat_id = str(activity.get("threatId") or activity.get("threat_id") or "").strip()
    time_ms = _parse_time_ms(activity.get("createdAt") or activity.get("updatedAt"))
    # Activities are audit context, not malware detections — informational severity.
    severity_id = 1
    status_id = 1
    extra: dict[str, Any] = {
        "activity_type_name": type_label,
    }
    if type_id is not None:
        extra["activity_type_id"] = type_id
    if threat_id:
        extra["threat_id"] = threat_id
    return _base_finding(
        case_name=case_name,
        system_name=system_name or computer,
        vendor_id=vendor_id,
        kind="activity",
        title=title,
        desc=title,
        time_ms=time_ms,
        severity_id=severity_id,
        status_id=status_id,
        device_name=computer or system_name,
        agent_id=agent_id,
        agent_uuid=agent_uuid,
        system_linked=system_linked,
        analytic_name=type_label,
        extra_unmapped=extra,
    )
