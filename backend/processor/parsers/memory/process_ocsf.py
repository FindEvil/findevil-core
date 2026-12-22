"""OCSF Process Activity (1007) mapping for memory process rows (#518).

ADR 0016: create time known → activity_id 1 (Launch); else 99 (Other).
Command lines are indexed unredacted (Gate 1).
"""

from __future__ import annotations

from typing import Any

from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION

OCSF_CLASS_UID = 1007
OCSF_CATEGORY_UID = 1
OCSF_SEVERITY_ID = 1
OCSF_ACTIVITY_LAUNCH = 1
OCSF_ACTIVITY_OTHER = 99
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
REQUIRED_PROCESS_RECORD_FIELDS = frozenset(
    {
        "class_uid",
        "type_uid",
        "activity_id",
        "category_uid",
        "severity_id",
        "kind",
        "capture_time_known",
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
        "processed_file_id",
        "image_sha256",
        "engine",
        "engine_version",
        "os_build",
    }
)


def _type_uid(activity_id: int) -> int:
    return OCSF_CLASS_UID * 100 + int(activity_id)


def process_row_to_ocsf(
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
    """Build one indexed memory process document from a flat engine row."""
    create_ms = row.get("create_time_ms")
    capture_time_known = create_ms is not None
    activity_id = OCSF_ACTIVITY_LAUNCH if capture_time_known else OCSF_ACTIVITY_OTHER

    process: dict[str, Any] = {
        "pid": row.get("pid"),
        "name": row.get("name"),
    }
    if row.get("ppid") is not None:
        process["parent_process"] = {"pid": row["ppid"]}
    if row.get("path"):
        process["file"] = {"path": row["path"]}
    if row.get("command_line") is not None:
        # Gate 1: command lines are indexed unredacted (including empty string).
        process["cmd_line"] = row["command_line"]
        process["command_line"] = row["command_line"]
    if create_ms is not None:
        process["created_time"] = create_ms
    if row.get("exit_time_ms") is not None:
        process["exit_time"] = row["exit_time_ms"]

    unmapped: dict[str, Any] = {
        "kind": "process",
        "processed_file_id": processed_file_id,
        "image_sha256": image_sha256,
        "engine": engine_name,
        "engine_version": engine_version,
        "os_build": os_build,
    }

    doc: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "type_uid": _type_uid(activity_id),
        "activity_id": activity_id,
        "category_uid": OCSF_CATEGORY_UID,
        "severity_id": OCSF_SEVERITY_ID,
        "kind": "process",
        "capture_time_known": capture_time_known,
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
        doc["time"] = create_ms
    else:
        doc["time"] = None

    user_sid = row.get("user_sid")
    if user_sid:
        doc["actor"] = {"user": {"uid": user_sid}}

    return doc
