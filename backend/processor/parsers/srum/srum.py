"""SRUM core: ID map, time helpers, counters, and provider-table orchestration.

Network Data Usage, Network Connectivity (#380), and Application Resource
Usage (#381) emit records via the table-reader seam. Other SRUM tables remain
``skipped_table``. Column meanings from libyal esedb-kb SRUM format notes
(public).
"""

from __future__ import annotations

import logging
import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

logger = logging.getLogger(__name__)

# Provider table GUIDs from libyal esedb-kb SRUM format notes (public).
TABLE_ID_MAP = "SruDbIdMapTable"
TABLE_NETWORK_USAGE = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
TABLE_APP_RESOURCE = "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
TABLE_NETWORK_CONNECTIVITY = "{DD6636C4-8929-4683-974E-22C046A43763}"

# Record labels for srum_table (Plan A).
SRUM_TABLE_NETWORK_USAGE = "network_usage"
SRUM_TABLE_APP_RESOURCE = "app_resource_usage"
SRUM_TABLE_NETWORK_CONNECTIVITY = "network_connectivity"

ID_TYPE_USER_SID = 3
OLE_EPOCH = datetime(1899, 12, 30, tzinfo=timezone.utc)
FILETIME_TICKS_PER_SECOND = 10_000_000
UNIX_EPOCH_AS_FILETIME = 116444736000000000


@dataclass
class SrumParseCounters:
    """Parse-result counters (filled by ID map + provider-table tickets)."""

    rows_per_table: dict[str, int] = field(default_factory=dict)
    unresolved_id: int = 0
    corrupt_rows: int = 0
    unreadable_tables: int = 0
    skipped_table: int = 0
    db_state: str = "unknown"
    id_map_entries: int = 0
    skipped_table_names: list[str] = field(default_factory=list)
    missing_columns: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ResolvedId:
    """Lookup result for an AppId / UserId; raw ID is kept when parseable."""

    raw_id: Optional[int]
    value: Optional[str]
    id_kind: str  # "app" | "user" | "unknown"
    resolved: bool


@dataclass
class SruIdMap:
    """In-memory SruDbIdMapTable lookup built once per file."""

    _entries: dict[int, tuple[int, Optional[str]]] = field(default_factory=dict)

    def add(self, id_index: int, id_type: int, value: Optional[str]) -> None:
        self._entries[int(id_index)] = (int(id_type), value)

    def resolve(self, raw_id: Any) -> ResolvedId:
        try:
            key = int(raw_id)
        except (TypeError, ValueError):
            # Unparseable ID → null (never fabricate raw_id=0).
            return ResolvedId(raw_id=None, value=None, id_kind="unknown", resolved=False)
        entry = self._entries.get(key)
        if entry is None:
            return ResolvedId(raw_id=key, value=None, id_kind="unknown", resolved=False)
        id_type, value = entry
        kind = "user" if id_type == ID_TYPE_USER_SID else "app"
        return ResolvedId(
            raw_id=key,
            value=value,
            id_kind=kind,
            resolved=value is not None,
        )

    def __len__(self) -> int:
        return len(self._entries)


@dataclass
class SrumParseOutcome:
    ok: bool
    counters: SrumParseCounters
    id_map: SruIdMap
    reason: Optional[str] = None
    _record_iter: Any = field(default=None, repr=False, compare=False)

    def iter_records(self) -> Iterator[dict[str, Any]]:
        """Stream provider-table records. Drain to finalize per-table counters."""
        if self._record_iter is None:
            return iter(())
        return self._record_iter

    def close_records(self) -> None:
        """Release the record iterator (and owned table reader) if still open."""
        record_iter = self._record_iter
        self._record_iter = None
        if record_iter is None:
            return
        close = getattr(record_iter, "close", None)
        if callable(close):
            close()


def decode_sid_bytes(data: bytes) -> Optional[str]:
    """Decode a Windows NT SID blob to ``S-1-…`` (format notes / SID binary layout)."""
    if not data or len(data) < 8:
        return None
    revision = data[0]
    sub_auth_count = data[1]
    if revision != 1 or sub_auth_count > 15:
        return None
    needed = 8 + 4 * sub_auth_count
    if len(data) < needed:
        return None
    authority = int.from_bytes(data[2:8], "big")
    parts = [f"S-1-{authority}"]
    for i in range(sub_auth_count):
        parts.append(str(struct.unpack_from("<I", data, 8 + 4 * i)[0]))
    return "-".join(parts)


def decode_id_blob(id_type: int, blob: Any) -> Optional[str]:
    """Decode IdBlob by IdType: UTF-16LE text for apps, binary SID for users."""
    if blob is None:
        return None
    if id_type == ID_TYPE_USER_SID:
        if isinstance(blob, str) and blob.startswith("S-1-"):
            return blob
        if isinstance(blob, (bytes, bytearray)):
            return decode_sid_bytes(bytes(blob))
        return None

    if isinstance(blob, str):
        text = blob.replace("\x00", "").strip()
        return text or None
    if isinstance(blob, (bytes, bytearray)):
        raw = bytes(blob)
        try:
            text = raw.decode("utf-16-le", "replace").replace("\x00", "").strip()
        except Exception:
            return None
        return text or None
    return None


def _row_get(row: dict[str, Any], *names: str) -> Any:
    lower_map = {str(key).casefold(): value for key, value in row.items()}
    for name in names:
        if name.casefold() in lower_map:
            return lower_map[name.casefold()]
    return None


def _row_has(row: dict[str, Any], *names: str) -> bool:
    lower = {str(key).casefold() for key in row}
    return any(name.casefold() in lower for name in names)


def as_int(value: Any) -> Optional[int]:
    """Coerce a seam cell (int / float / LE bytes / str) to int; else None."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value:  # NaN
            return None
        return int(value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if not raw:
            return None
        n = len(raw)
        try:
            if n == 1:
                return raw[0]
            if n == 2:
                return struct.unpack("<h", raw)[0]
            if n <= 4:
                return struct.unpack("<i", raw.ljust(4, b"\x00")[:4])[0]
            return struct.unpack("<q", raw.ljust(8, b"\x00")[:8])[0]
        except struct.error:
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 10)
        except ValueError:
            return None
    return None


def datetime_to_iso_utc(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def build_id_map_from_rows(rows: Iterable[dict[str, Any]]) -> SruIdMap:
    """Build an ID map from hand-built or seam-emitted SruDbIdMapTable rows."""
    id_map = SruIdMap()
    for row in rows:
        raw_index = _row_get(row, "IdIndex", "idindex")
        raw_type = _row_get(row, "IdType", "idtype")
        blob = _row_get(row, "IdBlob", "idblob")
        if raw_index is None or raw_type is None:
            continue
        # IdIndex / IdType may arrive as little-endian bytes from the seam.
        try:
            if isinstance(raw_index, (bytes, bytearray)):
                if len(raw_index) < 4:
                    continue
                id_index = struct.unpack("<i", bytes(raw_index[:4]))[0]
            else:
                id_index = int(raw_index)
            if isinstance(raw_type, (bytes, bytearray)):
                if not raw_type:
                    continue
                id_type = int(raw_type[0])
            else:
                id_type = int(raw_type)
        except (TypeError, ValueError, struct.error):
            continue
        value = decode_id_blob(id_type, blob)
        id_map.add(id_index, id_type, value)
    return id_map


def resolve_with_counter(
    id_map: SruIdMap,
    raw_id: Any,
    counters: SrumParseCounters,
) -> ResolvedId:
    """Resolve one ID; count ``unresolved_id`` when the map has no usable value."""
    resolved = id_map.resolve(raw_id)
    if not resolved.resolved:
        counters.unresolved_id += 1
    return resolved


def ole_date_to_utc(value: Any) -> Optional[datetime]:
    """Convert an OLE Automation date to UTC. Zero/sentinel → None (never 1899)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if dt.year <= 1899:
            return None
        return dt
    if isinstance(value, (bytes, bytearray)):
        if len(value) < 8:
            return None
        try:
            value = struct.unpack("<d", bytes(value[:8]))[0]
        except struct.error:
            return None
    try:
        days = float(value)
    except (TypeError, ValueError):
        return None
    if days == 0.0 or days != days:  # zero or NaN
        return None
    try:
        dt = OLE_EPOCH + timedelta(days=days)
    except (OverflowError, ValueError):
        return None
    if dt.year <= 1899:
        return None
    return dt.astimezone(timezone.utc)


def filetime_to_utc(value: Any) -> Optional[datetime]:
    """Convert a Windows FILETIME to UTC. Zero/sentinel → None (never 1601)."""
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        if dt.year <= 1601:
            return None
        return dt
    if isinstance(value, (bytes, bytearray)):
        if len(value) < 8:
            return None
        ticks = int.from_bytes(bytes(value[:8]), "little", signed=False)
    else:
        try:
            ticks = int(value)
        except (TypeError, ValueError):
            return None
    if ticks == 0:
        return None
    try:
        seconds = (ticks - UNIX_EPOCH_AS_FILETIME) / FILETIME_TICKS_PER_SECOND
        dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    if dt.year <= 1601:
        return None
    return dt


def ole_date_to_unix_ms(value: Any) -> Optional[int]:
    dt = ole_date_to_utc(value)
    if dt is None:
        return None
    return int(dt.timestamp() * 1000)


def filetime_to_unix_ms(value: Any) -> Optional[int]:
    dt = filetime_to_utc(value)
    if dt is None:
        return None
    return int(dt.timestamp() * 1000)


def _note_missing(
    row: dict[str, Any],
    counters: SrumParseCounters,
    *names: str,
) -> None:
    """Count absent columns (tolerated; field stays null)."""
    if not _row_has(row, *names):
        counters.missing_columns += 1


def _base_record(
    row: dict[str, Any],
    id_map: SruIdMap,
    counters: SrumParseCounters,
    *,
    srum_table: str,
    system_name: str,
    source_path: str,
    db_state: str,
    include_network_ids: bool = False,
) -> dict[str, Any]:
    """Shared fields for provider-table rows (by column name).

    ``include_network_ids`` adds ``interface_luid`` / ``l2_profile_id`` (and
    counts them when missing) for Network Data Usage / Connectivity.
    """
    for col in ("TimeStamp", "AppId", "UserId"):
        _note_missing(row, counters, col)
    if include_network_ids:
        _note_missing(row, counters, "InterfaceLuid")
        _note_missing(row, counters, "L2ProfileId")

    # Missing AppId/UserId → null (never fabricate raw_id=0).
    if _row_has(row, "AppId"):
        app = resolve_with_counter(id_map, as_int(_row_get(row, "AppId")), counters)
        app_id: Optional[int] = app.raw_id
        app_name = app.value
    else:
        app_id = None
        app_name = None
    if _row_has(row, "UserId"):
        user = resolve_with_counter(id_map, as_int(_row_get(row, "UserId")), counters)
        user_id: Optional[int] = user.raw_id
        user_sid = user.value
    else:
        user_id = None
        user_sid = None

    ts = ole_date_to_utc(_row_get(row, "TimeStamp"))
    rec: dict[str, Any] = {
        "srum_table": srum_table,
        "timestamp": datetime_to_iso_utc(ts),
        "app_id": app_id,
        "app_name": app_name,
        "user_id": user_id,
        "user_sid": user_sid,
        "db_state": db_state,
        "system_name": system_name,
        "source_path": source_path,
    }
    if include_network_ids:
        rec["interface_luid"] = as_int(_row_get(row, "InterfaceLuid"))
        rec["l2_profile_id"] = as_int(_row_get(row, "L2ProfileId"))
    return rec


def map_network_usage_row(
    row: dict[str, Any],
    id_map: SruIdMap,
    counters: SrumParseCounters,
    *,
    system_name: str,
    source_path: str,
    db_state: str,
) -> dict[str, Any]:
    """Map one Network Data Usage row (libyal column names)."""
    if not isinstance(row, dict):
        raise TypeError("network usage row must be a dict")
    _note_missing(row, counters, "BytesSent")
    _note_missing(row, counters, "BytesRecvd", "BytesReceived")
    rec = _base_record(
        row,
        id_map,
        counters,
        srum_table=SRUM_TABLE_NETWORK_USAGE,
        system_name=system_name,
        source_path=source_path,
        db_state=db_state,
        include_network_ids=True,
    )
    rec["bytes_sent"] = as_int(_row_get(row, "BytesSent"))
    # Prefer BytesRecvd (ESE name); accept BytesReceived as an alias.
    rec["bytes_received"] = as_int(_row_get(row, "BytesRecvd", "BytesReceived"))
    return rec


def map_network_connectivity_row(
    row: dict[str, Any],
    id_map: SruIdMap,
    counters: SrumParseCounters,
    *,
    system_name: str,
    source_path: str,
    db_state: str,
) -> dict[str, Any]:
    """Map one Network Connectivity row (libyal column names)."""
    if not isinstance(row, dict):
        raise TypeError("network connectivity row must be a dict")
    _note_missing(row, counters, "ConnectedTime")
    _note_missing(row, counters, "ConnectStartTime")
    rec = _base_record(
        row,
        id_map,
        counters,
        srum_table=SRUM_TABLE_NETWORK_CONNECTIVITY,
        system_name=system_name,
        source_path=source_path,
        db_state=db_state,
        include_network_ids=True,
    )
    rec["connected_time"] = as_int(_row_get(row, "ConnectedTime"))
    rec["connect_start_time"] = datetime_to_iso_utc(
        filetime_to_utc(_row_get(row, "ConnectStartTime"))
    )
    return rec


# App Resource Usage columns from libyal esedb-kb (ticket #381 scope).
_APP_RESOURCE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("ForegroundCycleTime", "foreground_cycle_time"),
    ("BackgroundCycleTime", "background_cycle_time"),
    ("FaceTime", "face_time"),
    ("ForegroundBytesRead", "foreground_bytes_read"),
    ("ForegroundBytesWritten", "foreground_bytes_written"),
    ("ForegroundNumReadOperations", "foreground_num_read_operations"),
    ("ForegroundNumWriteOperations", "foreground_num_write_operations"),
    ("BackgroundBytesRead", "background_bytes_read"),
    ("BackgroundBytesWritten", "background_bytes_written"),
    ("BackgroundNumReadOperations", "background_num_read_operations"),
    ("BackgroundNumWriteOperations", "background_num_write_operations"),
)


def map_app_resource_usage_row(
    row: dict[str, Any],
    id_map: SruIdMap,
    counters: SrumParseCounters,
    *,
    system_name: str,
    source_path: str,
    db_state: str,
) -> dict[str, Any]:
    """Map one Application Resource Usage row (libyal column names).

    Face time and other columns missing on some Windows builds stay null and
    increment ``missing_columns``; the parse continues.
    """
    if not isinstance(row, dict):
        raise TypeError("app resource usage row must be a dict")
    for ese_name, _field in _APP_RESOURCE_COLUMNS:
        _note_missing(row, counters, ese_name)
    rec = _base_record(
        row,
        id_map,
        counters,
        srum_table=SRUM_TABLE_APP_RESOURCE,
        system_name=system_name,
        source_path=source_path,
        db_state=db_state,
        include_network_ids=False,
    )
    for ese_name, field_name in _APP_RESOURCE_COLUMNS:
        rec[field_name] = as_int(_row_get(row, ese_name))
    return rec


_PROVIDER_TABLE_MAPPERS: dict[str, tuple[str, Callable[..., dict[str, Any]]]] = {
    TABLE_NETWORK_USAGE.casefold(): (TABLE_NETWORK_USAGE, map_network_usage_row),
    TABLE_APP_RESOURCE.casefold(): (TABLE_APP_RESOURCE, map_app_resource_usage_row),
    TABLE_NETWORK_CONNECTIVITY.casefold(): (
        TABLE_NETWORK_CONNECTIVITY,
        map_network_connectivity_row,
    ),
}

# OCSF Process Activity (Other) — see docs/adr/0014-srum-ocsf-process-activity.md
OCSF_CLASS_UID = 1007
OCSF_CATEGORY_UID = 1
OCSF_ACTIVITY_ID = 99  # Other (hourly aggregates, not discrete launches)
OCSF_TYPE_UID = OCSF_CLASS_UID * 100 + OCSF_ACTIVITY_ID
OCSF_SEVERITY_ID = 1
OCSF_METADATA = {
    "version": "1.7.0",
    "product": {"name": "FindEvil SRUM Parser", "version": "1.0"},
    "profiles": ["host"],
}

# Flat provider fields that land under unmapped.srum (Plan A + tickets #380/#381).
SRUM_UNMAPPED_FIELD_NAMES: tuple[str, ...] = (
    "srum_table",
    "timestamp",
    "app_id",
    "app_name",
    "user_id",
    "user_sid",
    "interface_luid",
    "l2_profile_id",
    "bytes_sent",
    "bytes_received",
    "connected_time",
    "connect_start_time",
    "foreground_cycle_time",
    "background_cycle_time",
    "face_time",
    "foreground_bytes_read",
    "foreground_bytes_written",
    "foreground_num_read_operations",
    "foreground_num_write_operations",
    "background_bytes_read",
    "background_bytes_written",
    "background_num_read_operations",
    "background_num_write_operations",
    "db_state",
    "source_path",
)


def _process_from_app_name(app_name: Optional[str]) -> dict[str, Any]:
    """Map resolved SRUM app string to OCSF process.name / process.file.path."""
    if not app_name:
        return {}
    normalized = app_name.replace("\\", "/")
    leaf = normalized.rstrip("/").split("/")[-1] or app_name
    process: dict[str, Any] = {"name": leaf}
    if "\\" in app_name or "/" in app_name:
        process["file"] = {"path": app_name}
    return process


def _iso_to_unix_ms(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.astimezone(timezone.utc).timestamp() * 1000)


def record_to_ocsf(record: dict[str, Any]) -> dict[str, Any]:
    """Convert a flat provider-table record to OCSF Process Activity (Other).

    SRUM-specific counters and IDs live under ``unmapped.srum`` (ADR 0014).
    """
    if not isinstance(record, dict):
        raise TypeError("SRUM record must be a dict")

    srum_fields: dict[str, Any] = {
        key: record[key] for key in SRUM_UNMAPPED_FIELD_NAMES if key in record
    }

    time_ms = _iso_to_unix_ms(record.get("timestamp"))
    system_name = record.get("system_name") or "unknown"

    doc: dict[str, Any] = {
        "class_uid": OCSF_CLASS_UID,
        "type_uid": OCSF_TYPE_UID,
        "activity_id": OCSF_ACTIVITY_ID,
        "category_uid": OCSF_CATEGORY_UID,
        "severity_id": OCSF_SEVERITY_ID,
        "device": {"name": system_name, "type_id": 0},
        "unmapped": {"srum": srum_fields},
        "metadata": dict(OCSF_METADATA),
    }
    if time_ms is not None:
        doc["time"] = time_ms

    process = _process_from_app_name(record.get("app_name"))
    if process:
        doc["process"] = process

    user_sid = record.get("user_sid")
    if user_sid:
        doc["actor"] = {"user": {"uid": user_sid}}

    return doc


def iter_provider_records(
    reader: Any,
    table_names: list[str],
    id_map: SruIdMap,
    counters: SrumParseCounters,
    *,
    system_name: str,
    source_path: str,
) -> Iterator[dict[str, Any]]:
    """Yield records for handled provider tables; count skipped/unreadable/corrupt."""
    db_state = counters.db_state
    for name in table_names:
        folded = name.casefold()
        if folded == TABLE_ID_MAP.casefold():
            continue

        handled = _PROVIDER_TABLE_MAPPERS.get(folded)
        if handled is None:
            counters.skipped_table += 1
            counters.skipped_table_names.append(name)
            counters.rows_per_table.setdefault(name, 0)
            continue

        guid, mapper = handled
        emitted = 0
        try:
            for row in reader.iter_rows(name):
                try:
                    record = mapper(
                        row,
                        id_map,
                        counters,
                        system_name=system_name,
                        source_path=source_path,
                        db_state=db_state,
                    )
                except Exception:
                    logger.debug("SRUM: corrupt row in %s (skipped)", guid, exc_info=True)
                    counters.corrupt_rows += 1
                    continue
                if record is None:
                    counters.corrupt_rows += 1
                    continue
                emitted += 1
                yield record
        except Exception:
            logger.warning("SRUM: unreadable table %s", guid, exc_info=True)
            counters.unreadable_tables += 1
        finally:
            # Count rows already emitted even if the table fails mid-stream.
            counters.rows_per_table[guid] = emitted


def run_srum_parse(
    path: str | Path,
    *,
    reader: Any = None,
    system_name: str = "unknown",
    source_path: str | None = None,
) -> SrumParseOutcome:
    """Open SRUDB.dat (or use an injected reader), build the ID map, stream rows.

    Network Data Usage, Network Connectivity, and Application Resource Usage
    rows are available via :meth:`SrumParseOutcome.iter_records` (streaming;
    does not load the whole DB). Other tables are ``skipped_table``.
    Drain ``iter_records()`` to finalize per-table counters and release the
    reader when this function opened it.
    """
    from .table_reader import SrumOpenError, open_table_reader

    counters = SrumParseCounters()
    id_map = SruIdMap()
    owns_reader = reader is None
    resolved_source = source_path if source_path is not None else str(path)

    try:
        if reader is None:
            reader = open_table_reader(path)
        counters.db_state = getattr(reader, "db_state", "unknown") or "unknown"

        try:
            names = list(reader.table_names())
        except Exception:
            logger.exception("SRUM: failed listing tables in %s", path)
            counters.unreadable_tables += 1

            def _empty() -> Iterator[dict[str, Any]]:
                try:
                    yield from ()
                finally:
                    if owns_reader and reader is not None:
                        close = getattr(reader, "close", None)
                        if callable(close):
                            close()

            return SrumParseOutcome(
                ok=True, counters=counters, id_map=id_map, _record_iter=_empty()
            )

        id_map_name = None
        for name in names:
            if name.casefold() == TABLE_ID_MAP.casefold():
                id_map_name = name
                break

        if id_map_name is not None:
            try:
                # ID map is small; load once into the lookup dict.
                rows = list(reader.iter_rows(id_map_name))
                id_map = build_id_map_from_rows(rows)
                counters.rows_per_table[TABLE_ID_MAP] = len(rows)
                counters.id_map_entries = len(id_map)
            except Exception:
                logger.exception("SRUM: unreadable %s in %s", TABLE_ID_MAP, path)
                counters.unreadable_tables += 1
        else:
            counters.rows_per_table[TABLE_ID_MAP] = 0

        def _generate() -> Iterator[dict[str, Any]]:
            try:
                yield from iter_provider_records(
                    reader,
                    names,
                    id_map,
                    counters,
                    system_name=system_name,
                    source_path=resolved_source,
                )
            finally:
                if owns_reader and reader is not None:
                    close = getattr(reader, "close", None)
                    if callable(close):
                        close()

        return SrumParseOutcome(
            ok=True,
            counters=counters,
            id_map=id_map,
            _record_iter=_generate(),
        )
    except SrumOpenError as exc:
        counters.db_state = counters.db_state or "unknown"
        if owns_reader and reader is not None:
            close = getattr(reader, "close", None)
            if callable(close):
                close()
        return SrumParseOutcome(
            ok=False,
            counters=counters,
            id_map=id_map,
            reason=exc.reason,
        )
