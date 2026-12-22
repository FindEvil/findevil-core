"""OCSF Network Activity (4001) mapping for memory network rows (#519).

ADR 0016: connections stay in the ``memory`` index (``kind: network``), not
the existing ``network`` Artifact family. Time known → activity from TCP
state; else activity_id 99 (Other) with ``capture_time_known: false``.
"""

from __future__ import annotations

from typing import Any

from processor.memory_engine.constants import MEMPROCFS_ENGINE_NAME, MEMPROCFS_ENGINE_VERSION

OCSF_CLASS_UID = 4001
OCSF_CATEGORY_UID = 4
OCSF_SEVERITY_ID = 1
OCSF_ACTIVITY_OPEN = 1
OCSF_ACTIVITY_LISTEN = 7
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
REQUIRED_NETWORK_RECORD_FIELDS = frozenset(
    {
        "class_uid",
        "type_uid",
        "activity_id",
        "category_uid",
        "severity_id",
        "kind",
        "capture_time_known",
        "process",
        "src_endpoint",
        "dst_endpoint",
        "connection_info",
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
        "state",
        "processed_file_id",
        "image_sha256",
        "engine",
        "engine_version",
        "os_build",
    }
)

_PROTO_NUM = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
}


def _type_uid(activity_id: int) -> int:
    return OCSF_CLASS_UID * 100 + int(activity_id)


def _activity_for_state(state: str | None) -> int:
    label = (state or "").upper()
    if label == "LISTEN":
        return OCSF_ACTIVITY_LISTEN
    if label == "ESTABLISHED":
        return OCSF_ACTIVITY_OPEN
    return OCSF_ACTIVITY_OTHER


def _endpoint(ip: str | None, port: int | None) -> dict[str, Any]:
    ep: dict[str, Any] = {}
    if ip is not None:
        ep["ip"] = ip
    if port is not None:
        ep["port"] = port
    return ep


def network_row_to_ocsf(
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
    """Build one indexed memory network document from a flat engine row."""
    time_ms = row.get("time_ms")
    capture_time_known = time_ms is not None
    state = row.get("state")
    # Prefer Listen / Open from TCP state; other states map to Other.
    activity_id = _activity_for_state(state)

    proto = str(row.get("proto") or "tcp").lower()
    connection_info: dict[str, Any] = {
        "protocol_name": proto,
        "protocol_num": _PROTO_NUM.get(proto, 0),
    }

    unmapped: dict[str, Any] = {
        "kind": "network",
        "state": state,
        "processed_file_id": processed_file_id,
        "image_sha256": image_sha256,
        "engine": engine_name,
        "engine_version": engine_version,
        "os_build": os_build,
    }
    if row.get("state_code") is not None:
        unmapped["state_code"] = row["state_code"]

    doc: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "type_uid": _type_uid(activity_id),
        "activity_id": activity_id,
        "category_uid": OCSF_CATEGORY_UID,
        "severity_id": OCSF_SEVERITY_ID,
        "kind": "network",
        "capture_time_known": capture_time_known,
        "process": {"pid": row.get("pid")},
        "src_endpoint": _endpoint(row.get("local_ip"), row.get("local_port")),
        "dst_endpoint": _endpoint(row.get("remote_ip"), row.get("remote_port")),
        "connection_info": connection_info,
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
