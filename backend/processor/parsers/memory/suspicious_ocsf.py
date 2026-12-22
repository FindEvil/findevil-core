"""OCSF Detection Finding (2004) mapping for memory suspicious-sign rows (#520).

ADR 0016: injected/unbacked executable memory and hidden/unlinked process
signs only; linked to pid. Time is null unless the engine supplies one
(``capture_time_known: false`` by default).
"""

from __future__ import annotations

from typing import Any

from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION

OCSF_CLASS_UID = 2004
OCSF_CATEGORY_UID = 2
OCSF_SEVERITY_ID = 3
OCSF_ACTIVITY_CREATE = 1
OCSF_ACTIVITY_OTHER = 99
OCSF_STATUS_NEW = 1
OCSF_METADATA = {
    "version": "1.7.0",
    "product": {
        "name": "FindEvil Memory Parser",
        "vendor_name": "Find Evil",
        "version": "1.0",
    },
    "profiles": ["host"],
}

# Exact field set asserted by unit tests (ticket AC).
REQUIRED_SUSPICIOUS_RECORD_FIELDS = frozenset(
    {
        "class_uid",
        "type_uid",
        "activity_id",
        "category_uid",
        "severity_id",
        "kind",
        "capture_time_known",
        "finding_info",
        "process",
        "device",
        "unmapped",
        "metadata",
        "type",
        "case_name",
        "system_name",
    }
)

REQUIRED_UNMAPPED_FIELDS = frozenset(
    {
        "kind",
        "sign_type",
        "processed_file_id",
        "image_sha256",
        "engine",
        "engine_version",
        "os_build",
    }
)

_SIGN_TITLES: dict[str, str] = {
    "PE_INJECT": "Injected PE in process memory",
    "PRIVATE_RWX": "Private executable RWX memory",
    "PRIVATE_RX": "Private executable RX memory",
    "NOIMAGE_RWX": "Non-image executable RWX memory",
    "NOIMAGE_RX": "Non-image executable RX memory",
    "PROC_NOLINK": "Process unlinked from EPROCESS list",
    "PE_NOLINK": "Module unlinked from PEB LDR",
    "PEB_BAD_LDR": "Process PEB LDR list anomalous",
}


def _type_uid(activity_id: int) -> int:
    return OCSF_CLASS_UID * 100 + int(activity_id)


def _va_hex(virtual_address: Any) -> str | None:
    try:
        if virtual_address is None:
            return None
        return hex(int(virtual_address))
    except (TypeError, ValueError):
        return None


def suspicious_row_to_ocsf(
    row: dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    processed_file_id: int | None,
    image_sha256: str,
    os_build: str | None,
    engine_name: str = MEMPROCFS_ENGINE_NAME,
    engine_version: str = MEMPROCFS_ENGINE_VERSION,
) -> dict[str, Any]:
    """Build one indexed memory suspicious document from a flat engine row."""
    time_ms = row.get("time_ms")
    capture_time_known = time_ms is not None
    activity_id = OCSF_ACTIVITY_CREATE if capture_time_known else OCSF_ACTIVITY_OTHER
    sign_type = str(row.get("sign_type") or "UNKNOWN").upper()
    pid = row.get("pid")
    process_name = row.get("process_name")
    va_hex = _va_hex(row.get("virtual_address"))
    detail = row.get("detail")

    title = _SIGN_TITLES.get(sign_type, f"Memory suspicious sign {sign_type}")
    finding_uid_parts = [sign_type, str(pid if pid is not None else ""), va_hex or "0"]
    finding_uid = ":".join(finding_uid_parts)

    finding_info: dict[str, Any] = {
        "uid": finding_uid,
        "title": title,
        "analytic": {"name": sign_type, "type": "MemProcFS FindEvil"},
    }
    if detail:
        finding_info["desc"] = detail

    process: dict[str, Any] = {"pid": pid}
    if process_name:
        process["name"] = process_name

    unmapped: dict[str, Any] = {
        "kind": "suspicious",
        "sign_type": sign_type,
        "processed_file_id": processed_file_id,
        "image_sha256": image_sha256,
        "engine": engine_name,
        "engine_version": engine_version,
        "os_build": os_build,
    }
    if va_hex is not None:
        unmapped["virtual_address"] = va_hex
    if row.get("virtual_address") is not None:
        unmapped["virtual_address_int"] = row.get("virtual_address")
    if detail:
        unmapped["detail"] = detail

    doc: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "type_uid": _type_uid(activity_id),
        "activity_id": activity_id,
        "category_uid": OCSF_CATEGORY_UID,
        "severity_id": OCSF_SEVERITY_ID,
        "status_id": OCSF_STATUS_NEW,
        "kind": "suspicious",
        "capture_time_known": capture_time_known,
        "finding_info": finding_info,
        "process": process,
        "device": {"name": system_name or "unknown", "type_id": 0},
        "unmapped": unmapped,
        "metadata": {
            **OCSF_METADATA,
            "product": {
                **OCSF_METADATA["product"],
                "name": f"FindEvil Memory Parser ({engine_name})",
                "version": engine_version,
            },
        },
        "type": "memory",
        "case_name": case_name,
        "system_name": system_name,
    }
    if capture_time_known:
        doc["time"] = time_ms
    else:
        doc["time"] = None
    return doc
