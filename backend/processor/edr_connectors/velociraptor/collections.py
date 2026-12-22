"""List finished Velociraptor collections for one System (AC 28, 34)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from processor.edr_connectors.velociraptor.client import VelociraptorClient
from processor.edr_connectors.velociraptor.limits import LimitValidationError
from processor.models import Organization, OrganizationVelociraptorIntegration, System
from processor.velociraptor_sync import _velociraptor_block, parse_last_seen_at

from .import_storage import resolve_import_destination

FLOWS_QUERY = "flows"
UPLOADS_QUERY = "uploads"

FINISHED_STATES = frozenset(
    {
        "FINISHED",
        "COMPLETE",
        "COMPLETED",
        "ERROR",
        "FAILED",
    }
)

COLLECTION_CAP_MESSAGE = (
    "This collection is larger than the organization's per-collection "
    "Velociraptor limit. An admin can raise the limit."
)


class CollectionListError(ValueError):
    """Plain-language failure when listing collections."""


def system_client_id(system: System) -> str:
    block = _velociraptor_block(system.system_metadata or {})
    return str(block.get("client_id") or "").strip()


def _as_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _first_str(row: dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def _artifacts_from_flow(row: dict[str, Any]) -> list[str]:
    names: list[str] = []
    raw = row.get("artifacts_with_results") or row.get("ArtifactsWithResults") or []
    if isinstance(raw, list):
        names.extend(str(item) for item in raw if item)
    request = row.get("request") or row.get("Request") or {}
    if isinstance(request, dict):
        nested = request.get("artifacts") or request.get("Artifacts") or []
        if isinstance(nested, list):
            for item in nested:
                text = str(item).strip()
                if text and text not in names:
                    names.append(text)
    return names


def _creator_from_flow(row: dict[str, Any]) -> str:
    request = row.get("request") or row.get("Request") or {}
    if isinstance(request, dict):
        creator = _first_str(request, "creator", "Creator", "user", "User")
        if creator:
            return creator
    return _first_str(row, "creator", "Creator", "user", "User")


def _time_iso(row: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        parsed = parse_last_seen_at(row.get(key))
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat()
    return None


def _upload_size(row: dict[str, Any]) -> int:
    return _as_int(
        row.get("Size")
        or row.get("size")
        or row.get("file_size")
        or row.get("uploaded_size")
        or row.get("uncompressed_size")
        or 0
    )


def upload_components(row: dict[str, Any]) -> list[str]:
    components = row.get("Components") or row.get("components") or row.get("vfs_components")
    if isinstance(components, list) and components:
        return [str(part) for part in components if str(part)]
    vfs_path = _first_str(row, "vfs_path", "VFSPath", "path")
    if vfs_path:
        return [part for part in vfs_path.replace("\\", "/").split("/") if part]
    return []


def upload_original_path(row: dict[str, Any]) -> str:
    original = _first_str(
        row,
        "client_path",
        "ClientPath",
        "original_path",
        "OriginalPath",
        "file_path",
        "FilePath",
        "path",
    )
    if original:
        return original
    components = upload_components(row)
    if components:
        # Drop VFS prefix clients/<id>/collections/<flow>/uploads
        trimmed = list(components)
        if "uploads" in trimmed:
            idx = trimmed.index("uploads")
            trimmed = trimmed[idx + 1 :] or trimmed[-1:]
        elif "collections" in trimmed and len(trimmed) > 4:
            trimmed = trimmed[4:]
        return "/".join(trimmed)
    return "unnamed"


def _uploads_stats(client: VelociraptorClient, client_id: str, flow_id: str) -> tuple[int, int]:
    rows = client.run_query(
        UPLOADS_QUERY,
        {"ClientId": client_id, "FlowId": flow_id},
    )
    count = 0
    total = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        count += 1
        total += _upload_size(row)
    return count, total


def list_system_collections(
    *,
    case: Organization,
    system: System,
    integration: OrganizationVelociraptorIntegration,
    client: VelociraptorClient,
) -> dict[str, Any]:
    """Finished flows with uploads for one System only (AC 28)."""
    if system.organization_id != case.id:
        raise CollectionListError("System not found in this organization.")
    client_id = system_client_id(system)
    if not client_id:
        raise CollectionListError("This system has no Velociraptor client id. Sync agents first.")

    dest = resolve_import_destination(case)
    max_collection = int(integration.max_collection_bytes)
    max_file = int(integration.max_file_bytes)

    rows = client.run_query(FLOWS_QUERY, {"ClientId": client_id})
    collections: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        flow_client = _first_str(row, "client_id", "ClientId")
        if flow_client and flow_client != client_id:
            continue
        state = _first_str(row, "state", "State", "status", "Status").upper()
        if state and state not in FINISHED_STATES:
            continue
        flow_id = _first_str(row, "session_id", "SessionId", "flow_id", "FlowId")
        if not flow_id:
            continue

        upload_count = row.get("total_uploaded_files")
        if upload_count is None:
            upload_count = row.get("TotalUploadedFiles")
        upload_bytes = row.get("total_uploaded_bytes")
        if upload_bytes is None:
            upload_bytes = row.get("TotalUploadedBytes")
        if upload_count is None or upload_bytes is None:
            counted, sized = _uploads_stats(client, client_id, flow_id)
            if upload_count is None:
                upload_count = counted
            if upload_bytes is None:
                upload_bytes = sized
        upload_count = _as_int(upload_count)
        upload_bytes = _as_int(upload_bytes)
        if upload_count <= 0 and upload_bytes <= 0:
            continue

        over_cap = upload_bytes > max_collection
        collections.append(
            {
                "flow_id": flow_id,
                "client_id": client_id,
                "system_id": system.id,
                "artifacts": _artifacts_from_flow(row),
                "creator": _creator_from_flow(row),
                "state": state or "FINISHED",
                "created_at": _time_iso(
                    row, "create_time", "CreateTime", "start_time", "StartTime"
                ),
                "started_at": _time_iso(row, "start_time", "StartTime"),
                "finished_at": _time_iso(row, "active_time", "ActiveTime", "end_time", "EndTime"),
                "upload_count": upload_count,
                "upload_bytes": upload_bytes,
                "import_disabled": over_cap,
                "import_disabled_reason": COLLECTION_CAP_MESSAGE if over_cap else "",
            }
        )

    return {
        "system_id": system.id,
        "system_name": system.name,
        "client_id": client_id,
        "collections": collections,
        "count": len(collections),
        "empty": len(collections) == 0,
        "empty_message": (
            "No finished collections with uploads were found for this system."
            if not collections
            else ""
        ),
        "max_file_bytes": max_file,
        "max_collection_bytes": max_collection,
        "storage": dest.to_api_dict(),
    }


def assert_listed_collection_within_cap(listed_bytes: int, max_collection_bytes: int) -> None:
    if int(listed_bytes) > int(max_collection_bytes):
        raise LimitValidationError(COLLECTION_CAP_MESSAGE)


def parse_flow_collected_at(row: dict[str, Any]) -> datetime | None:
    return parse_last_seen_at(
        row.get("create_time")
        or row.get("CreateTime")
        or row.get("start_time")
        or row.get("StartTime")
    )
