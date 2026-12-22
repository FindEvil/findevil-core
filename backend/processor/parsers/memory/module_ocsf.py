"""OCSF Module Activity (1005) mapping for memory module rows (#519).

ADR 0016: pid + module path/base/size; no file bytes. Load time is almost
never available from MemProcFS ``module_list``, so activity_id is 99 (Other)
with ``capture_time_known: false`` unless a load time is supplied.
"""

from __future__ import annotations

from typing import Any

from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION

OCSF_CLASS_UID = 1005
OCSF_CATEGORY_UID = 1
OCSF_SEVERITY_ID = 1
OCSF_ACTIVITY_LOAD = 1
OCSF_ACTIVITY_OTHER = 99
OCSF_LOAD_TYPE_UNKNOWN = 0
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
REQUIRED_MODULE_RECORD_FIELDS = frozenset(
    {
        "class_uid",
        "type_uid",
        "activity_id",
        "category_uid",
        "severity_id",
        "kind",
        "capture_time_known",
        "process",
        "actor",
        "module",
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


def _base_address_hex(base: Any) -> str | None:
    try:
        if base is None:
            return None
        return hex(int(base))
    except (TypeError, ValueError):
        return None


def module_row_to_ocsf(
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
    """Build one indexed memory module document from a flat engine row."""
    load_ms = row.get("load_time_ms")
    capture_time_known = load_ms is not None
    activity_id = OCSF_ACTIVITY_LOAD if capture_time_known else OCSF_ACTIVITY_OTHER
    pid = row.get("pid")
    path = row.get("path")
    size = row.get("size")
    base_hex = _base_address_hex(row.get("base"))

    module_obj: dict[str, Any] = {
        "load_type_id": OCSF_LOAD_TYPE_UNKNOWN,
    }
    if base_hex is not None:
        module_obj["base_address"] = base_hex
    file_obj: dict[str, Any] = {}
    if path:
        file_obj["path"] = path
        module_obj["name"] = row.get("name") or path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if size is not None:
        file_obj["size"] = size
    if file_obj:
        module_obj["file"] = file_obj

    unmapped: dict[str, Any] = {
        "kind": "module",
        "processed_file_id": processed_file_id,
        "image_sha256": image_sha256,
        "engine": engine_name,
        "engine_version": engine_version,
        "os_build": os_build,
        "base": row.get("base"),
        "size": size,
    }

    doc: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "type_uid": _type_uid(activity_id),
        "activity_id": activity_id,
        "category_uid": OCSF_CATEGORY_UID,
        "severity_id": OCSF_SEVERITY_ID,
        "kind": "module",
        "capture_time_known": capture_time_known,
        "process": {"pid": pid},
        "actor": {"process": {"pid": pid}},
        "module": module_obj,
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
        doc["time"] = load_ms
    else:
        doc["time"] = None
    return doc
