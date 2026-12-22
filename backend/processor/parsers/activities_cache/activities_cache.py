"""Parse ActivitiesCache.db into Activities cache OCSF records."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

logger = logging.getLogger(__name__)

OCSF_VERSION = "1.7.0"
PROCESS_CLASS_UID = 1007
PROCESS_ACTIVITY_LAUNCH = 1
PROCESS_TYPE_UID = PROCESS_CLASS_UID * 100 + PROCESS_ACTIVITY_LAUNCH
FS_CLASS_UID = 1001
FS_ACTIVITY_READ = 2
FS_TYPE_UID = FS_CLASS_UID * 100 + FS_ACTIVITY_READ
CATEGORY_SYSTEM = 1
SEVERITY_INFO = 1

CLIPBOARD_ACTIVITY_TYPES = frozenset({10, 11, 12, 16})
APP_ENGAGEMENT_ACTIVITY_TYPES = frozenset({5, 6})

_WIN_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_UNC_PATH_RE = re.compile(r"^\\\\[^\\]")
_FILE_URI_RE = re.compile(r"^file:", re.IGNORECASE)

KIND_APP = "app_engagement"
KIND_CONTENT = "content_opened"
KIND_CLIPBOARD = "clipboard"
KIND_OTHER = "other"


def records_from_path(path: str | Path) -> list[dict[str, Any]]:
    """Emit Activities cache OCSF records from an ActivitiesCache.db Artifact."""
    db_path = Path(path)
    if not db_path.is_file():
        return []
    try:
        return _parse_sqlite(db_path)
    except Exception:
        logger.exception("Activities cache parse failed for %s", db_path)
        return []


def classify_record_kind(
    activity_type: int | None,
    payload: dict[str, Any] | None,
    clipboard_text: str,
    content_uri: str,
) -> str:
    """Return record_kind from ActivityType plus payload/clipboard/content."""
    if (activity_type in CLIPBOARD_ACTIVITY_TYPES) or clipboard_text:
        return KIND_CLIPBOARD
    if _looks_like_file_path(content_uri) or _looks_like_file_path(
        str((payload or {}).get("displayText") or "")
    ):
        return KIND_CONTENT
    payload_type = str((payload or {}).get("type") or "")
    if activity_type in APP_ENGAGEMENT_ACTIVITY_TYPES or payload_type in {
        "UserEngaged",
        "UserActivity",
    }:
        return KIND_APP
    return KIND_OTHER


def _parse_sqlite(db_path: Path) -> list[dict[str, Any]]:
    tmp_dir = tempfile.mkdtemp(prefix="activities_cache_")
    try:
        dest = Path(tmp_dir) / db_path.name
        shutil.copy2(db_path, dest)
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = db_path.parent / f"{db_path.name}{suffix}"
            if sidecar.is_file():
                shutil.copy2(sidecar, Path(tmp_dir) / sidecar.name)
        conn = sqlite3.connect(str(dest))
        conn.row_factory = sqlite3.Row
        try:
            tables = _table_names(conn)
            if "Activity" not in tables:
                return []
            ctx = _path_context(db_path)
            package_names = _package_names(conn) if "Activity_PackageId" in tables else {}
            activity_rows = _select_rows(conn, "Activity")
            operation_rows = (
                _select_rows(conn, "ActivityOperation")
                if "ActivityOperation" in tables
                else []
            )
            majority_device = _majority_platform_device_id(activity_rows + operation_rows)
            records: list[dict[str, Any]] = []
            for row in activity_rows:
                rec = _row_to_record(
                    row,
                    ctx,
                    package_names,
                    majority_device,
                    source_table="activity",
                )
                if rec:
                    records.append(rec)
            for row in operation_rows:
                rec = _row_to_record(
                    row,
                    ctx,
                    package_names,
                    majority_device,
                    source_table="activity_operation",
                )
                if rec:
                    records.append(rec)
            return records
        finally:
            conn.close()
    except (sqlite3.Error, OSError, UnicodeError):
        return []
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _table_names(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {str(r[0]) for r in rows}


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    return {str(r[1]) for r in rows}


def _select_rows(conn: sqlite3.Connection, table: str) -> list[sqlite3.Row]:
    cols = _columns(conn, table)
    if not cols:
        return []
    quoted = ", ".join(f'"{c}"' for c in sorted(cols))
    return list(conn.execute(f'SELECT {quoted} FROM "{table}"'))


def _package_names(conn: sqlite3.Connection) -> dict[str, str]:
    """ActivityId → preferred executable / package name."""
    cols = _columns(conn, "Activity_PackageId")
    if "ActivityId" not in cols or "PackageName" not in cols:
        return {}
    has_platform = "Platform" in cols
    mapping: dict[str, str] = {}
    for row in conn.execute("SELECT * FROM Activity_PackageId"):
        activity_id = str(_row_get(row, "ActivityId") or "")
        package = str(_row_get(row, "PackageName") or "")
        if not activity_id or not package:
            continue
        platform = str(_row_get(row, "Platform") or "").lower() if has_platform else ""
        current = mapping.get(activity_id, "")
        if platform in {"windows_win32", "win32"} or package.lower().endswith(".exe"):
            mapping[activity_id] = package
        elif not current:
            mapping[activity_id] = package
    return mapping


def _row_to_record(
    row: sqlite3.Row,
    ctx: dict[str, str],
    package_names: dict[str, str],
    majority_device: str,
    *,
    source_table: str,
) -> dict[str, Any] | None:
    activity_id = str(_row_get(row, "Id") or "")
    activity_type = _as_int(_row_get(row, "ActivityType"))
    payload = _parse_json_blob(_row_get(row, "Payload"))
    clipboard_text = _clipboard_text(_row_get(row, "ClipboardPayload"), payload)
    content_uri = _content_uri(payload)
    kind = classify_record_kind(activity_type, payload, clipboard_text, content_uri)
    time_ms = _timestamp_ms(row)
    process_name = _process_name(row, payload, package_names, activity_id)
    file_path = _file_path_from_uri(content_uri) if kind == KIND_CONTENT else ""
    if not file_path and kind == KIND_CONTENT:
        file_path = str((payload or {}).get("displayText") or "")
    on_host = _is_on_host(row, majority_device)

    rec: dict[str, Any] = {
        "severity_id": SEVERITY_INFO,
        "time": time_ms,
        "device": {"name": "unknown", "type_id": 0},
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "FindEvil Activities Cache Parser", "version": "1.0"},
            "profiles": ["host"],
        },
        "unmapped": {
            "record_kind": kind,
            "on_host": on_host,
            "source_table": source_table,
            "source_path": ctx.get("source_path") or "",
        },
    }
    if ctx.get("os_user"):
        rec["actor"] = {"user": {"name": ctx["os_user"]}}
    if activity_type is not None:
        rec["unmapped"]["activity_type"] = activity_type
    if activity_id:
        rec["unmapped"]["activity_id"] = activity_id
    op_type = _as_int(_row_get(row, "OperationType"))
    if source_table == "activity_operation" and op_type is not None:
        rec["unmapped"]["operation_type"] = op_type
    app_display = str((payload or {}).get("appDisplayName") or "")
    if app_display:
        rec["unmapped"]["app_display_name"] = app_display
    display_text = str((payload or {}).get("displayText") or "")
    if display_text:
        rec["unmapped"]["display_text"] = display_text
    if content_uri:
        rec["unmapped"]["content_uri"] = content_uri
    if clipboard_text:
        rec["unmapped"]["clipboard_text"] = clipboard_text
    platform_device = str(_row_get(row, "PlatformDeviceId") or "")
    if platform_device:
        rec["unmapped"]["platform_device_id"] = platform_device
    duration = _as_int((payload or {}).get("activeDurationSeconds"))
    if duration is not None:
        rec["unmapped"]["active_duration_seconds"] = duration

    if kind == KIND_CONTENT:
        rec["class_uid"] = FS_CLASS_UID
        rec["activity_id"] = FS_ACTIVITY_READ
        rec["type_uid"] = FS_TYPE_UID
        rec["category_uid"] = CATEGORY_SYSTEM
        name = os.path.basename(file_path.replace("\\", "/")) if file_path else ""
        rec["file"] = {"path": file_path or content_uri, "name": name or "unknown"}
    else:
        rec["class_uid"] = PROCESS_CLASS_UID
        rec["activity_id"] = PROCESS_ACTIVITY_LAUNCH
        rec["type_uid"] = PROCESS_TYPE_UID
        rec["category_uid"] = CATEGORY_SYSTEM
        rec["process"] = {"name": process_name or app_display or "unknown"}
    return rec


def _is_on_host(row: sqlite3.Row, majority_device: str) -> bool:
    is_local = _row_get(row, "IsLocalOnly")
    if is_local in (1, "1", True):
        return True
    device_id = str(_row_get(row, "PlatformDeviceId") or "")
    if not device_id:
        return True
    if not majority_device:
        return True
    return device_id == majority_device


def _majority_platform_device_id(rows: list[sqlite3.Row]) -> str:
    counts: dict[str, int] = {}
    for row in rows:
        device_id = str(_row_get(row, "PlatformDeviceId") or "")
        if device_id:
            counts[device_id] = counts.get(device_id, 0) + 1
    if not counts:
        return ""
    return max(counts.items(), key=lambda item: item[1])[0]


def _process_name(
    row: sqlite3.Row,
    payload: dict[str, Any] | None,
    package_names: dict[str, str],
    activity_id: str,
) -> str:
    if activity_id and package_names.get(activity_id):
        pkg = package_names[activity_id]
        if pkg.lower().endswith(".exe") or "\\" in pkg or "/" in pkg:
            return os.path.basename(pkg.replace("\\", "/"))
        exe = _exe_from_app_id(_row_get(row, "AppId"))
        return exe or pkg
    exe = _exe_from_app_id(_row_get(row, "AppId"))
    if exe:
        return exe
    return str((payload or {}).get("appDisplayName") or "")


def _exe_from_app_id(raw: Any) -> str:
    parsed = _parse_json_blob(raw)
    if isinstance(parsed, list):
        win32 = ""
        first = ""
        for item in parsed:
            if not isinstance(item, dict):
                continue
            app = str(item.get("application") or "")
            platform = str(item.get("platform") or "").lower()
            if not first and app:
                first = app
            if platform in {"windows_win32", "win32"} and app:
                win32 = app
                break
        name = win32 or first
        return os.path.basename(name.replace("\\", "/")) if name else ""
    if isinstance(parsed, dict):
        app = str(parsed.get("application") or "")
        return os.path.basename(app.replace("\\", "/")) if app else ""
    text = str(raw or "")
    if text.lower().endswith(".exe"):
        return os.path.basename(text.replace("\\", "/"))
    return ""


def _content_uri(payload: dict[str, Any] | None) -> str:
    if not payload:
        return ""
    for key in ("contentUri", "contenturi", "content", "activationUri"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _clipboard_text(raw_clipboard: Any, payload: dict[str, Any] | None) -> str:
    parsed = _parse_json_blob(raw_clipboard)
    text = _extract_clipboard_text(parsed)
    if text:
        return text
    if payload:
        nested = payload.get("clipboardPayload") or payload.get("clipboard")
        text = _extract_clipboard_text(nested)
        if text:
            return text
    if isinstance(raw_clipboard, (bytes, bytearray)):
        try:
            decoded = raw_clipboard.decode("utf-8").strip()
            if decoded and not decoded.startswith("{"):
                return decoded
        except UnicodeDecodeError:
            return ""
    if isinstance(raw_clipboard, str) and raw_clipboard.strip() and not raw_clipboard.strip().startswith(("{", "[")):
        return raw_clipboard.strip()
    return ""


def _extract_clipboard_text(parsed: Any) -> str:
    if parsed is None:
        return ""
    if isinstance(parsed, str):
        return parsed.strip()
    if isinstance(parsed, dict):
        for key in ("content", "text", "clipboardData"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ""
    if isinstance(parsed, list):
        parts: list[str] = []
        for item in parsed:
            chunk = _extract_clipboard_text(item)
            if chunk:
                parts.append(chunk)
        return "\n".join(parts)
    return ""


def _looks_like_file_path(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    if _FILE_URI_RE.match(text):
        parsed = urlparse(text)
        if parsed.scheme.lower() == "file":
            return True
        return True
    if _WIN_PATH_RE.match(text) or _UNC_PATH_RE.match(text):
        return True
    return False


def _file_path_from_uri(uri: str) -> str:
    text = (uri or "").strip()
    if not text:
        return ""
    if _FILE_URI_RE.match(text):
        parsed = urlparse(text)
        path = unquote(parsed.path or "")
        if parsed.netloc and parsed.netloc not in {"localhost", ""}:
            return f"\\\\{parsed.netloc}{path.replace('/', '\\')}"
        if path.startswith("/") and len(path) > 2 and path[2] == ":":
            path = path[1:]
        return path.replace("/", "\\") if re.match(r"^[A-Za-z]:", path) else path
    return text.replace("/", "\\") if _WIN_PATH_RE.match(text) else text


def _timestamp_ms(row: sqlite3.Row) -> int:
    for key in ("StartTime", "LastModifiedTime", "LastModifiedOnClient", "EndTime"):
        ms = _to_unix_ms(_row_get(row, key))
        if ms:
            return ms
    return 0


def _to_unix_ms(value: Any) -> int:
    if value is None or value == "":
        return 0
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0
    if number <= 0:
        return 0
    if number >= 1_000_000_000_000:
        return int(number)
    if number >= 1_000_000_000:
        return int(number * 1000)
    return int(number * 1000)


def _parse_json_blob(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _as_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _row_get(row: sqlite3.Row, key: str) -> Any:
    try:
        return row[key]
    except (IndexError, KeyError):
        return None


def _path_context(db_path: Path) -> dict[str, str]:
    parts = Path(str(db_path).replace("\\", "/")).parts
    return {
        "source_path": str(db_path),
        "os_user": _os_user_from_parts(parts),
    }


def _os_user_from_parts(parts: tuple[str, ...]) -> str:
    lowered = [p.lower() for p in parts]
    if "users" in lowered:
        idx = lowered.index("users")
        if idx + 1 < len(parts):
            candidate = parts[idx + 1]
            if candidate not in {".", ".."}:
                return candidate
    return ""
