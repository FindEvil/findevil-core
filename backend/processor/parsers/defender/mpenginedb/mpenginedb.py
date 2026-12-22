"""Map eight MpEngineDb v1 tables to OCSF records with WAL row provenance.

Reads are strictly read-only. The encrypted evidence file is never opened with
SQLite; ``container.open_plaintext`` writes a private temp image and deletes it.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...document_id import hashed_document_id
from .container import ContainerError, open_plaintext
from .provenance import build_provenance_map, provenance_for_row, row_values_fingerprint_hex
from .reader import (
    TARGET_TABLES,
    ImageSchema,
    MpEngineDbError,
    RawRow,
    connect_hardened,
    enforce_size_cap,
    find_wal,
    limits_from_env,
    read_table,
    refuse_hostile_path,
)

OCSF_VERSION = "1.7.0"
DETECTION_CLASS = 2004
DETECTION_CATEGORY = 2
FILE_CLASS = 1001
FILE_CATEGORY = 1
PROCESS_CLASS = 1007
PROCESS_CATEGORY = 1
ACTIVITY_OTHER = 99
ACTIVITY_CREATE = 1
ACTIVITY_LAUNCH = 1
SEVERITY_INFORMATIONAL = 1
SEVERITY_MEDIUM = 2
SEVERITY_HIGH = 4
OCSF_STATUS_RESOLVED = 4

# 100-ns ticks between 1601-01-01 and 1970-01-01.
_FILETIME_UNIX_DELTA = 116444736000000000
_ASR_PREFIX = "AsrRuleStateChangeFor:"
_GUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_PID_START_RE = re.compile(
    r"pid:(?P<pid>\d+),ProcessStart:(?P<start>\d+)",
    re.IGNORECASE,
)
_EXECUTABLE_SUFFIXES = (".exe", ".dll", ".scr", ".com", ".cpl", ".msi")

# FileHashes stores MD5 in the column named SHA1 and SHA-1 in the column named MD5.
_SWAPPED_HASHES: tuple[tuple[str, str, int, str], ...] = (
    ("MD5", "SHA1", 1, "MD5"),
    ("SHA-1", "MD5", 2, "SHA-1"),
)
_DIRECT_HASHES: tuple[tuple[str, str, int, str], ...] = (
    ("SHA-256", "SHA256", 3, "SHA-256"),
)

_EMIT_TABLES = tuple(
    name
    for name in TARGET_TABLES
    if name not in ("RollingQueuesTables",)
)


def _filetime_bound(year: int) -> int:
    dt = datetime(year, 1, 1, tzinfo=timezone.utc)
    unix_ms = int(dt.timestamp() * 1000)
    return unix_ms * 10_000 + _FILETIME_UNIX_DELTA


FILETIME_MIN = _filetime_bound(1980)
FILETIME_MAX = _filetime_bound(2107)  # exclusive


@dataclass
class ParseOutcome:
    """Records plus parse stats. ``error`` set means FAILED and zero records."""

    records: list[dict[str, Any]]
    stats: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def filetime_to_unix_ms(value: Any) -> int | None:
    """FILETIME → Unix milliseconds, or None when the value is unusable."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < FILETIME_MIN or value >= FILETIME_MAX:
        return None
    return (value - _FILETIME_UNIX_DELTA) // 10_000


def _iso_utc(unix_ms: int) -> str:
    dt = datetime.fromtimestamp(unix_ms / 1000.0, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{unix_ms % 1000:03d}Z"


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _blob_hex(value: Any) -> str | None:
    if isinstance(value, memoryview):
        value = bytes(value)
    if isinstance(value, bytes):
        return value.hex() if value else None
    if isinstance(value, str) and value:
        return value
    return None


def _win_name(path: str) -> str:
    trimmed = path.replace("/", "\\").rstrip("\\")
    if not trimmed:
        return ""
    return trimmed.split("\\")[-1]


def format_vsn(value: int) -> str:
    serial = value & 0xFFFFFFFF
    return f"{(serial >> 16) & 0xFFFF:04X}-{serial & 0xFFFF:04X}"


def split_file_id(value: int) -> tuple[int, int]:
    if value < 0:
        value += 1 << 64
    entry = value & ((1 << 48) - 1)
    sequence = (value >> 48) & 0xFFFF
    return entry, sequence


def _dir_names(parent: Path) -> set[str]:
    return {entry.name for entry in parent.iterdir()}


def collected_artifact_path(path: Path) -> str:
    text = path.as_posix().replace("\\", "/")
    parts = Path(text).parts
    if "media" in parts:
        index = parts.index("media")
        if len(parts) > index + 3:
            return "/".join(parts[index + 3 :])
    return text.lstrip("/")


def parse_mpenginedb(path: str | Path) -> ParseOutcome:
    """Decrypt (or pass through) ``path`` and emit OCSF records for all v1 tables."""
    db = Path(path)
    limits = limits_from_env()
    stats: dict[str, Any] = {
        "tables_missing": [],
        "tables_empty": [],
        "columns_missing": {},
        "columns_extra": {},
        "skipped_objects": [],
        "skipped_invalid_time": 0,
        "text_truncated": 0,
        "records": 0,
    }
    try:
        refuse_hostile_path(db)
        enforce_size_cap(db, limits["max_db_bytes"], "database")
        wal = find_wal(db, max_wal_bytes=limits["max_wal_bytes"])
    except MpEngineDbError as exc:
        return ParseOutcome(records=[], stats=stats, error=exc.reason)

    try:
        before_names = _dir_names(db.parent)
    except OSError as exc:
        return ParseOutcome(
            records=[],
            stats=stats,
            error=f"cannot list evidence directory: {exc.strerror or exc}",
        )

    try:
        with open_plaintext(db, wal) as (image, container_stats):
            stats.update(
                {
                    "key_source": container_stats.key_source,
                    "protection": container_stats.protection,
                    "page_size": container_stats.page_size,
                    "wal_frames_committed": container_stats.wal_frames_committed,
                    "wal_frames_total": container_stats.wal_frames_total,
                    "wal_note": container_stats.wal_note,
                    "db_sha256_before": container_stats.db_sha256_before,
                    "db_sha256_after": container_stats.db_sha256_after,
                    "wal_sha256_before": container_stats.wal_sha256_before,
                    "wal_sha256_after": container_stats.wal_sha256_after,
                }
            )
            if container_stats.db_sha256_before != container_stats.db_sha256_after:
                raise MpEngineDbError("database hash changed during read")
            if wal is not None and (
                container_stats.wal_sha256_before != container_stats.wal_sha256_after
            ):
                raise MpEngineDbError("WAL hash changed during read")

            wal_contributed = container_stats.wal_frames_committed > 0
            provenance_map: dict[tuple[str, int], str] = {}
            if wal_contributed:
                with open_plaintext(db, None) as (base_image, _):
                    with connect_hardened(
                        image, max_text_bytes=limits["max_text_bytes"]
                    ) as (_, merged_schema):
                        provenance_map = build_provenance_map(
                            image,
                            base_image,
                            merged_schema,
                            max_rows=limits["max_rows"],
                            max_text_bytes=limits["max_text_bytes"],
                        )

            with connect_hardened(image, max_text_bytes=limits["max_text_bytes"]) as (
                conn,
                schema,
            ):
                raw_rows = _read_all(conn, schema, limits)

            _apply_schema_stats(stats, schema, raw_rows)
            records = _records_from_rows(
                raw_rows,
                stats,
                wal_contributed=wal_contributed,
                provenance_map=provenance_map,
                artifact_path=collected_artifact_path(db),
                db_sha16=container_stats.db_sha256_before[:16],
            )
    except (MpEngineDbError, ContainerError) as exc:
        reason = exc.reason if isinstance(exc, (MpEngineDbError, ContainerError)) else str(exc)
        stats["records"] = 0
        _note_dir_unchanged(db.parent, before_names, stats)
        return ParseOutcome(records=[], stats=stats, error=reason)
    except sqlite3.DatabaseError:
        stats["records"] = 0
        return ParseOutcome(
            records=[], stats=stats, error="MpEngineDb sqlite_master is unreadable"
        )

    dir_error = _note_dir_unchanged(db.parent, before_names, stats)
    if dir_error:
        return ParseOutcome(records=[], stats=stats, error=dir_error)
    stats["records"] = len(records)
    return ParseOutcome(records=records, stats=stats, error=None)


def records_from_path(path: str | Path) -> list[dict[str, Any]]:
    return parse_mpenginedb(path).records


def _note_dir_unchanged(parent: Path, before: set[str], stats: dict[str, Any]) -> str | None:
    try:
        after = _dir_names(parent)
    except OSError as exc:
        return f"cannot list evidence directory: {exc.strerror or exc}"
    if before != after:
        stats["evidence_dir_changed"] = True
        return "evidence directory changed during read"
    return None


def _read_all(conn: Any, schema: ImageSchema, limits: dict[str, int]) -> list[RawRow]:
    rows: list[RawRow] = []
    for canonical, info in schema.tables.items():
        rows.extend(
            read_table(
                conn,
                info,
                max_rows=limits["max_rows"],
                max_text_bytes=limits["max_text_bytes"],
            )
        )
    return rows


def _apply_schema_stats(
    stats: dict[str, Any], schema: ImageSchema, raw_rows: list[RawRow]
) -> None:
    stats["tables_missing"] = list(schema.missing_tables)
    stats["skipped_objects"] = list(schema.skipped_objects)
    stats["integrity_check"] = schema.integrity_check
    missing_cols: dict[str, list[str]] = {}
    extra_cols: dict[str, list[str]] = {}
    for name, info in schema.tables.items():
        if info.missing:
            missing_cols[name] = list(info.missing)
        if info.extra:
            extra_cols[name] = list(info.extra)
    stats["columns_missing"] = missing_cols
    stats["columns_extra"] = extra_cols
    present = {row.table for row in raw_rows}
    empty = []
    for name in _EMIT_TABLES:
        if name in schema.missing_tables:
            continue
        if name not in present:
            empty.append(name)
    stats["tables_empty"] = empty


def _records_from_rows(
    rows: list[RawRow],
    stats: dict[str, Any],
    *,
    wal_contributed: bool,
    provenance_map: dict[tuple[str, int], str],
    artifact_path: str,
    db_sha16: str,
) -> list[dict[str, Any]]:
    by_table: dict[str, list[RawRow]] = {}
    for row in rows:
        by_table.setdefault(row.table, []).append(row)

    queue_meta = _rolling_queue_meta(by_table.get("RollingQueuesTables", []))
    records: list[dict[str, Any]] = []

    for row in by_table.get("AttributePersistContext", []):
        rec = _attribute_record(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        if rec is not None:
            records.append(rec)
    for row in by_table.get("FileHashes", []):
        rec = _file_hash_record(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        if rec is not None:
            records.append(rec)
    for row in by_table.get("RollingQueuesValues", []):
        records.extend(
            _rolling_queue_records(row, queue_meta, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        )
    for row in by_table.get("BackupProcessInfo", []):
        records.extend(
            _backup_process_records(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        )
    for row in by_table.get("FileLowFiAsync", []):
        rec = _lowfi_record(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        if rec is not None:
            records.append(rec)
    for row in by_table.get("ProcessBlockHistory", []):
        rec = _process_block_record(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        if rec is not None:
            records.append(rec)
    for row in by_table.get("BmProcessInfo", []):
        rec = _bm_process_record(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        if rec is not None:
            records.append(rec)
    for row in by_table.get("RansomwareDetections", []):
        records.extend(
            _ransomware_records(row, _ctx_for(row, wal_contributed, provenance_map, artifact_path, db_sha16), stats)
        )
    return records


def _ctx_for(
    row: RawRow,
    wal_contributed: bool,
    provenance_map: dict[tuple[str, int], str],
    artifact_path: str,
    db_sha16: str,
) -> _EmitContext:
    return _EmitContext(
        provenance=provenance_for_row(
            row.table, row.row_id, wal_contributed=wal_contributed, provenance_map=provenance_map
        ),
        artifact_path=artifact_path,
        db_sha16=db_sha16,
    )


@dataclass
class _EmitContext:
    provenance: str
    artifact_path: str
    db_sha16: str


def _unmapped_base(kind: str, table: str, row: RawRow, ctx: _EmitContext) -> dict[str, Any]:
    body: dict[str, Any] = {
        "record_kind": kind,
        "source_table": table,
        "provenance": ctx.provenance,
        "artifact_path": ctx.artifact_path,
        "db_sha16": ctx.db_sha16,
    }
    if row.row_id is not None:
        body["row_id"] = row.row_id
    else:
        body["row_key"] = row_values_fingerprint_hex(row.values)
    return body


def _metadata() -> dict[str, Any]:
    return {
        "version": OCSF_VERSION,
        "product": {"name": "FindEvil MpEngineDb Parser", "version": "1.0"},
        "profiles": ["host"],
    }


def _note_truncation(row: RawRow, unmapped: dict[str, Any], stats: dict[str, Any]) -> None:
    if row.text_truncated:
        unmapped["text_truncated"] = True
        stats["text_truncated"] = int(stats.get("text_truncated") or 0) + 1


def _apply_time(
    record: dict[str, Any],
    main: Any,
    *,
    raw_name: str,
    secondary_present: bool,
    stats: dict[str, Any],
) -> bool:
    if isinstance(main, int) and not isinstance(main, bool):
        record["unmapped"][raw_name] = main
    unix_ms = filetime_to_unix_ms(main)
    if unix_ms is not None:
        record["time"] = unix_ms
        return True
    if secondary_present:
        record["unmapped"]["time_invalid"] = True
        return True
    stats["skipped_invalid_time"] = int(stats.get("skipped_invalid_time") or 0) + 1
    return False


def _secondary_time(unmapped: dict[str, Any], name: str, value: Any) -> None:
    if value is None:
        return
    if isinstance(value, int) and not isinstance(value, bool):
        unmapped[f"{name}_raw"] = value
        unix_ms = filetime_to_unix_ms(value)
        if unix_ms is not None:
            unmapped[name] = _iso_utc(unix_ms)


def _is_executable_path(path: str) -> bool:
    lower = path.lower().replace("/", "\\")
    return any(lower.endswith(suffix) for suffix in _EXECUTABLE_SUFFIXES)


def _queue_record_kind(entry_table: str) -> str:
    table = entry_table or ""
    lowered = table.lower()
    if lowered in {"gtechniquestable", "gtacticstable"}:
        return "attack_score"
    if lowered.startswith("tech-pid:") or lowered.startswith("tact-pid:"):
        return "attack_score"
    if lowered.startswith("inheritedtech-pid:") or lowered.startswith("inheritedtact-pid:"):
        return "attack_score"
    if table == "RecentThreatsOnMachine":
        return "recent_threat"
    if table.startswith("RQ_RecentExecDropped"):
        return "dropped_executable"
    return "queue_entry"


def _rolling_queue_meta(rows: list[RawRow]) -> dict[str, dict[str, Any]]:
    meta: dict[str, dict[str, Any]] = {}
    for row in rows:
        name = row.values.get("Name")
        if isinstance(name, str) and name:
            meta[name] = dict(row.values)
    return meta


def _rolling_queue_records(
    row: RawRow,
    queue_meta: dict[str, dict[str, Any]],
    ctx: _EmitContext,
    stats: dict[str, Any],
) -> list[dict[str, Any]]:
    values = row.values
    entry_table = values.get("EntryTable")
    entry_table_text = entry_table if isinstance(entry_table, str) else ""
    kind = _queue_record_kind(entry_table_text)
    unmapped = _unmapped_base(kind, "RollingQueuesValues", row, ctx)
    _note_truncation(row, unmapped, stats)
    unmapped["queue"] = entry_table_text
    entry_key = values.get("EntryKey")
    if isinstance(entry_key, str):
        unmapped["entry_key"] = entry_key
    entry_value = values.get("EntryValue")
    if entry_value:
        if isinstance(entry_value, str):
            unmapped["entry_value"] = entry_value
    for candidate in (entry_key, entry_value):
        if isinstance(candidate, str):
            technique = candidate.strip()
            if _TECHNIQUE_RE.match(technique):
                unmapped["technique_id"] = technique
                break
    expire = values.get("ExpireTime")
    secondary_present = expire is not None
    _secondary_time(unmapped, "expire_time", expire)
    prefix = entry_table_text.split(":", 1)[0]
    meta = queue_meta.get(prefix) or queue_meta.get(entry_table_text)
    if meta:
        if namespace := meta.get("Namespace"):
            if isinstance(namespace, str):
                unmapped["queue_namespace"] = namespace
        if capacity := _as_int(meta.get("Capacity")):
            unmapped["queue_capacity"] = capacity
        if ttl := _as_int(meta.get("TimeToLive")):
            unmapped["queue_ttl"] = ttl

    record: dict[str, Any] = {
        "class_uid": DETECTION_CLASS,
        "category_uid": DETECTION_CATEGORY,
        "activity_id": ACTIVITY_OTHER,
        "type_uid": DETECTION_CLASS * 100 + ACTIVITY_OTHER,
        "severity_id": SEVERITY_INFORMATIONAL,
        "is_alert": False,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "finding_info": {
            "uid": hashed_document_id("mpenginedb", kind, row.row_id, entry_table_text)[:32],
            "title": entry_table_text or kind,
        },
        "message": f"Defender queue {kind}",
        "unmapped": unmapped,
    }
    entry_key_text = unmapped.get("entry_key")
    if isinstance(entry_key_text, str):
        match = _PID_START_RE.search(entry_key_text)
        if match:
            pid = int(match.group("pid"))
            start_raw = int(match.group("start"))
            record["process"] = {"pid": pid}
            start_ms = filetime_to_unix_ms(start_raw)
            if start_ms is not None:
                record["process"]["created_time"] = start_ms
            unmapped["process_start_raw"] = start_raw
    if not _apply_time(
        record,
        values.get("InsertTime"),
        raw_name="insert_time_raw",
        secondary_present=secondary_present,
        stats=stats,
    ):
        return []
    return [record]


def _attribute_record(row: RawRow, ctx: _EmitContext, stats: dict[str, Any]) -> dict[str, Any] | None:
    values = row.values
    path = values.get("FilePath")
    path_text = path if isinstance(path, str) else None
    is_asr = bool(path_text and path_text.startswith(_ASR_PREFIX))
    kind = "asr_rule_state" if is_asr else "path_tag"
    unmapped = _unmapped_base(kind, "AttributePersistContext", row, ctx)
    _note_truncation(row, unmapped, stats)
    context = values.get("Context")
    if isinstance(context, str):
        unmapped["context"] = context
    title = context if isinstance(context, str) and context else (
        "ASR rule state" if is_asr else "path tag"
    )
    expire = values.get("ExpireTime")
    secondary_present = expire is not None
    _secondary_time(unmapped, "expire_time", expire)
    record: dict[str, Any] = {
        "class_uid": DETECTION_CLASS,
        "category_uid": DETECTION_CATEGORY,
        "activity_id": ACTIVITY_OTHER,
        "type_uid": DETECTION_CLASS * 100 + ACTIVITY_OTHER,
        "severity_id": SEVERITY_INFORMATIONAL,
        "is_alert": False,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "finding_info": {
            "uid": hashed_document_id("mpenginedb", kind, row.row_id, title)[:32],
            "title": title,
        },
        "unmapped": unmapped,
    }
    if is_asr:
        suffix = (path_text or "")[len(_ASR_PREFIX) :].strip()
        if _GUID_RE.match(suffix):
            unmapped["asr_rule_id"] = suffix
        record["message"] = f"Defender ASR rule state {suffix or title}"
    else:
        if path_text:
            record["file"] = {"path": path_text, "name": _win_name(path_text), "type_id": 1}
        record["message"] = f"Defender path tag {title}"
    if not _apply_time(
        record,
        values.get("InsertTime"),
        raw_name="insert_time_raw",
        secondary_present=secondary_present,
        stats=stats,
    ):
        return None
    return record


def _file_hash_record(row: RawRow, ctx: _EmitContext, stats: dict[str, Any]) -> dict[str, Any] | None:
    values = row.values
    unmapped = _unmapped_base("file_hashed", "FileHashes", row, ctx)
    _note_truncation(row, unmapped, stats)
    hashes: list[dict[str, Any]] = []
    for _caption, column, algorithm_id, algorithm in (*_SWAPPED_HASHES, *_DIRECT_HASHES):
        digest = _blob_hex(values.get(column))
        if digest:
            hashes.append(
                {"algorithm_id": algorithm_id, "algorithm": algorithm, "value": digest}
            )
    ssdeep = values.get("Ssdeep")
    if isinstance(ssdeep, str) and ssdeep:
        hashes.append({"algorithm_id": 5, "algorithm": "CTPH", "value": ssdeep})
    vsn = _as_int(values.get("VSN"))
    if vsn is not None:
        unmapped["volume_serial"] = format_vsn(vsn)
    file_id = _as_int(values.get("FileID"))
    if file_id is not None:
        entry, sequence = split_file_id(file_id)
        unmapped["mft_entry"] = str(entry)
        unmapped["mft_sequence"] = sequence
    usn = _as_int(values.get("USN"))
    if usn is not None:
        unmapped["usn"] = str(usn)
    lsh = _blob_hex(values.get("LSH"))
    if lsh:
        unmapped["lsh"] = lsh
    crc = _as_int(values.get("CRC"))
    if crc is not None:
        unmapped["crc"] = crc
    record: dict[str, Any] = {
        "class_uid": FILE_CLASS,
        "category_uid": FILE_CATEGORY,
        "activity_id": ACTIVITY_OTHER,
        "type_uid": FILE_CLASS * 100 + ACTIVITY_OTHER,
        "severity_id": SEVERITY_INFORMATIONAL,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "message": "Defender file hash observation",
        "unmapped": unmapped,
    }
    if hashes:
        record["file"] = {"hashes": hashes}
    if not _apply_time(
        record,
        values.get("InstanceTime"),
        raw_name="instance_time_raw",
        secondary_present=False,
        stats=stats,
    ):
        return None
    return record


def _backup_process_records(
    row: RawRow, ctx: _EmitContext, stats: dict[str, Any]
) -> list[dict[str, Any]]:
    values = row.values
    path = values.get("FilePath")
    path_text = path if isinstance(path, str) else None
    out: list[dict[str, Any]] = []

    def _common_unmapped(kind: str) -> dict[str, Any]:
        unmapped = _unmapped_base(kind, "BackupProcessInfo", row, ctx)
        _note_truncation(row, unmapped, stats)
        next_usn = _as_int(values.get("NextUSN"))
        if next_usn is not None:
            unmapped["next_usn"] = str(next_usn)
        policy = _as_int(values.get("AutomaticRemovalPolicy"))
        if policy is not None:
            unmapped["automatic_removal_policy"] = policy
        namespaces = values.get("ImpactedCBPNamespaces")
        if isinstance(namespaces, str) and namespaces:
            unmapped["impacted_cbp_namespaces"] = namespaces
        return unmapped

    rollback_unmapped = _common_unmapped("rollback_tracked")
    rollback: dict[str, Any] = {
        "class_uid": PROCESS_CLASS,
        "category_uid": PROCESS_CATEGORY,
        "activity_id": ACTIVITY_OTHER,
        "type_uid": PROCESS_CLASS * 100 + ACTIVITY_OTHER,
        "severity_id": SEVERITY_INFORMATIONAL,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "message": "Defender rollback tracking",
        "unmapped": rollback_unmapped,
    }
    if path_text:
        rollback["process"] = {"name": _win_name(path_text), "file": {"path": path_text, "name": _win_name(path_text)}}
    if _apply_time(
        rollback,
        values.get("InstanceTime"),
        raw_name="instance_time_raw",
        secondary_present=False,
        stats=stats,
    ):
        out.append(rollback)

    if path_text and _is_executable_path(path_text):
        launch_unmapped = _common_unmapped("process_first_start")
        launch: dict[str, Any] = {
            "class_uid": PROCESS_CLASS,
            "category_uid": PROCESS_CATEGORY,
            "activity_id": ACTIVITY_LAUNCH,
            "type_uid": PROCESS_CLASS * 100 + ACTIVITY_LAUNCH,
            "severity_id": SEVERITY_INFORMATIONAL,
            "metadata": _metadata(),
            "device": {"name": "unknown", "type_id": 0},
            "message": "Defender process first start",
            "unmapped": launch_unmapped,
        }
        launch["process"] = {"name": _win_name(path_text), "file": {"path": path_text, "name": _win_name(path_text)}}
        start_ms = filetime_to_unix_ms(values.get("FirstStartTime"))
        if start_ms is not None:
            launch["process"]["created_time"] = start_ms
        if isinstance(values.get("FirstStartTime"), int) and not isinstance(
            values.get("FirstStartTime"), bool
        ):
            launch_unmapped["first_start_time_raw"] = values.get("FirstStartTime")
        if _apply_time(
            launch,
            values.get("FirstStartTime"),
            raw_name="first_start_time_raw",
            secondary_present=False,
            stats=stats,
        ):
            out.append(launch)
    return out


def _lowfi_record(row: RawRow, ctx: _EmitContext, stats: dict[str, Any]) -> dict[str, Any] | None:
    values = row.values
    unmapped = _unmapped_base("lowfi_cloud_lookup", "FileLowFiAsync", row, ctx)
    _note_truncation(row, unmapped, stats)
    sig_seq = _as_int(values.get("SigSeq"))
    if sig_seq is not None:
        unmapped["sig_seq"] = sig_seq
    sig_sha = _blob_hex(values.get("SigSha"))
    if sig_sha:
        unmapped["sig_sha"] = sig_sha
    sig_sync = _as_int(values.get("SigIsSync"))
    if sig_sync is not None:
        unmapped["sig_is_sync"] = sig_sync
    file_name = values.get("FileName")
    name_text = file_name if isinstance(file_name, str) else None
    record: dict[str, Any] = {
        "class_uid": FILE_CLASS,
        "category_uid": FILE_CATEGORY,
        "activity_id": ACTIVITY_OTHER,
        "type_uid": FILE_CLASS * 100 + ACTIVITY_OTHER,
        "severity_id": SEVERITY_INFORMATIONAL,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "message": "Defender LowFi cloud lookup",
        "unmapped": unmapped,
    }
    if name_text:
        record["file"] = {"name": name_text, "type_id": 1}
        if "\\" in name_text or "/" in name_text:
            record["file"]["path"] = name_text
    if not _apply_time(
        record,
        values.get("InstanceTime"),
        raw_name="instance_time_raw",
        secondary_present=False,
        stats=stats,
    ):
        return None
    return record


def _process_block_record(row: RawRow, ctx: _EmitContext, stats: dict[str, Any]) -> dict[str, Any] | None:
    values = row.values
    unmapped = _unmapped_base("asr_block", "ProcessBlockHistory", row, ctx)
    _note_truncation(row, unmapped, stats)
    rule_id = values.get("RuleId")
    if isinstance(rule_id, str) and rule_id:
        unmapped["rule_id"] = rule_id
    is_audit = _as_int(values.get("IsAudit"))
    if is_audit is not None:
        unmapped["is_audit"] = bool(is_audit)
    for column, unmapped_key in (
        ("Action", "action"),
        ("ProcessTaintReason", "process_taint_reason"),
        ("ProcessIntegrity", "process_integrity"),
    ):
        val = _as_int(values.get(column))
        if val is not None:
            unmapped[unmapped_key] = val
    audit_mode = bool(is_audit)
    process_path = values.get("ProcessPath")
    target_path = values.get("TargetPath")
    record: dict[str, Any] = {
        "class_uid": DETECTION_CLASS,
        "category_uid": DETECTION_CATEGORY,
        "activity_id": ACTIVITY_CREATE,
        "type_uid": DETECTION_CLASS * 100 + ACTIVITY_CREATE,
        "severity_id": SEVERITY_MEDIUM if audit_mode else SEVERITY_HIGH,
        "is_alert": not audit_mode,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "finding_info": {
            "uid": hashed_document_id("mpenginedb", "asr_block", row.row_id, rule_id or "")[:32],
            "title": "Defender ASR block",
        },
        "message": "Defender ASR block",
        "unmapped": unmapped,
    }
    if isinstance(process_path, str) and process_path:
        record["process"] = {
            "file": {"path": process_path, "name": _win_name(process_path)},
        }
    if isinstance(target_path, str) and target_path:
        record["file"] = {"path": target_path, "name": _win_name(target_path), "type_id": 1}
    if not _apply_time(
        record,
        values.get("TimeStamp"),
        raw_name="timestamp_raw",
        secondary_present=False,
        stats=stats,
    ):
        return None
    return record


def _bm_process_record(row: RawRow, ctx: _EmitContext, stats: dict[str, Any]) -> dict[str, Any] | None:
    values = row.values
    unmapped = _unmapped_base("process_monitored", "BmProcessInfo", row, ctx)
    _note_truncation(row, unmapped, stats)
    pid = _as_int(values.get("PID"))
    image = values.get("ImageFileName")
    image_text = image if isinstance(image, str) else None
    cmd = values.get("CommandLineArgs")
    if isinstance(cmd, str) and cmd:
        unmapped["cmd_line"] = cmd
    ppid_hash = _blob_hex(values.get("PPidHash"))
    if ppid_hash:
        unmapped["ppid_hash"] = ppid_hash
    flags = _as_int(values.get("Flags"))
    if flags is not None:
        unmapped["flags"] = flags
    mon_flags = _as_int(values.get("MonitoringFlags_Flags"))
    if mon_flags is not None:
        unmapped["monitoring_flags"] = mon_flags
    process: dict[str, Any] = {}
    if pid is not None:
        process["pid"] = pid
    if image_text:
        process["name"] = _win_name(image_text)
        process["file"] = {"path": image_text, "name": _win_name(image_text)}
    if cmd:
        process["cmd_line"] = cmd
    start_ms = filetime_to_unix_ms(values.get("ProcessStartTime"))
    if start_ms is not None:
        process["created_time"] = start_ms
    record: dict[str, Any] = {
        "class_uid": PROCESS_CLASS,
        "category_uid": PROCESS_CATEGORY,
        "activity_id": ACTIVITY_LAUNCH,
        "type_uid": PROCESS_CLASS * 100 + ACTIVITY_LAUNCH,
        "severity_id": SEVERITY_INFORMATIONAL,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "message": "Defender monitored process",
        "process": process,
        "unmapped": unmapped,
    }
    if not _apply_time(
        record,
        values.get("ProcessStartTime"),
        raw_name="process_start_time_raw",
        secondary_present=False,
        stats=stats,
    ):
        return None
    return record


def _ransomware_records(
    row: RawRow, ctx: _EmitContext, stats: dict[str, Any]
) -> list[dict[str, Any]]:
    values = row.values
    guid_hex = _blob_hex(values.get("DetectionGuid"))
    out: list[dict[str, Any]] = []

    def _shared_unmapped(kind: str) -> dict[str, Any]:
        unmapped = _unmapped_base(kind, "RansomwareDetections", row, ctx)
        _note_truncation(row, unmapped, stats)
        if guid_hex:
            unmapped["detection_guid"] = guid_hex
        next_usn = _as_int(values.get("NextUSN"))
        if next_usn is not None:
            unmapped["next_usn"] = str(next_usn)
        namespaces = values.get("ImpactedCBPNamespaces")
        if isinstance(namespaces, str) and namespaces:
            unmapped["impacted_cbp_namespaces"] = namespaces
        lkg = values.get("LastKnownGoodTime")
        _secondary_time(unmapped, "last_known_good_time", lkg)
        provisional = values.get("ProvisionalRemediationTime")
        _secondary_time(unmapped, "provisional_remediation_time", provisional)
        instance = values.get("InstanceTime")
        if isinstance(instance, int) and not isinstance(instance, bool):
            unmapped["instance_time_raw"] = instance
        return unmapped

    detect_unmapped = _shared_unmapped("ransomware_detected")
    detected: dict[str, Any] = {
        "class_uid": DETECTION_CLASS,
        "category_uid": DETECTION_CATEGORY,
        "activity_id": ACTIVITY_CREATE,
        "type_uid": DETECTION_CLASS * 100 + ACTIVITY_CREATE,
        "severity_id": SEVERITY_HIGH,
        "is_alert": True,
        "metadata": _metadata(),
        "device": {"name": "unknown", "type_id": 0},
        "finding_info": {
            "uid": guid_hex or hashed_document_id("mpenginedb", "ransomware", row.row_id)[:32],
            "title": "Defender ransomware detection",
        },
        "message": "Defender ransomware detection",
        "unmapped": detect_unmapped,
    }
    if _apply_time(
        detected,
        values.get("DetectionTime"),
        raw_name="detection_time_raw",
        secondary_present=values.get("LastKnownGoodTime") is not None,
        stats=stats,
    ):
        out.append(detected)

    if values.get("RemediationCompleteTime") is not None:
        remed_unmapped = _shared_unmapped("ransomware_remediated")
        remediated: dict[str, Any] = {
            "class_uid": DETECTION_CLASS,
            "category_uid": DETECTION_CATEGORY,
            "activity_id": ACTIVITY_OTHER,
            "type_uid": DETECTION_CLASS * 100 + ACTIVITY_OTHER,
            "severity_id": SEVERITY_INFORMATIONAL,
            "status_id": OCSF_STATUS_RESOLVED,
            "is_alert": False,
            "metadata": _metadata(),
            "device": {"name": "unknown", "type_id": 0},
            "finding_info": {
                "uid": guid_hex or hashed_document_id("mpenginedb", "ransomware_fix", row.row_id)[:32],
                "title": "Defender ransomware remediation",
            },
            "message": "Defender ransomware remediation",
            "unmapped": remed_unmapped,
        }
        if _apply_time(
            remediated,
            values.get("RemediationCompleteTime"),
            raw_name="remediation_complete_time_raw",
            secondary_present=False,
            stats=stats,
        ):
            out.append(remediated)
    return out


__all__ = [
    "FILETIME_MAX",
    "FILETIME_MIN",
    "ParseOutcome",
    "collected_artifact_path",
    "filetime_to_unix_ms",
    "format_vsn",
    "parse_mpenginedb",
    "records_from_path",
    "split_file_id",
]
