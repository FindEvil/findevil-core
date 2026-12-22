"""Hardened read-only access to a plaintext MpEngineDb image.

Evidence paths are never opened with SQLite. Callers pass the private temp
image from ``container.open_plaintext``. This module:

- refuses symlink, UNC, and device-prefix paths before any read
- opens the image with ``mode=ro&immutable=1``
- runs optional ATTACH (for a later provenance join) *before* the authorizer
- then allows only SELECT/READ on the eight v1 tables (plus schema tables)
- caps DB size, WAL size, rows per table, and text/blob length

No path stored inside the database is opened.
"""

from __future__ import annotations

import os
import re
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

TARGET_TABLES: tuple[str, ...] = (
    "AttributePersistContext",
    "RollingQueuesTables",
    "RollingQueuesValues",
    "FileHashes",
    "BackupProcessInfo",
    "FileLowFiAsync",
    "ProcessBlockHistory",
    "BmProcessInfo",
    "RansomwareDetections",
)

EXPECTED_COLUMNS: dict[str, tuple[str, ...]] = {
    "AttributePersistContext": ("FilePath", "Context", "InsertTime", "ExpireTime"),
    "RollingQueuesTables": ("Name", "Namespace", "Capacity", "TimeToLive"),
    "RollingQueuesValues": (
        "EntryTable",
        "EntryKey",
        "EntryValue",
        "InsertTime",
        "ExpireTime",
    ),
    "FileHashes": (
        "SHA1",
        "MD5",
        "SHA256",
        "Ssdeep",
        "VSN",
        "FileID",
        "USN",
        "InstanceTime",
        "LSH",
        "CRC",
    ),
    "BackupProcessInfo": (
        "FilePath",
        "InstanceTime",
        "FirstStartTime",
        "NextUSN",
        "AutomaticRemovalPolicy",
        "ImpactedCBPNamespaces",
    ),
    "FileLowFiAsync": (
        "FileName",
        "InstanceTime",
        "SigSeq",
        "SigSha",
        "SigIsSync",
    ),
    "ProcessBlockHistory": (
        "TimeStamp",
        "ProcessPath",
        "TargetPath",
        "RuleId",
        "IsAudit",
        "Action",
        "ProcessTaintReason",
        "ProcessIntegrity",
    ),
    "BmProcessInfo": (
        "ProcessStartTime",
        "PID",
        "ImageFileName",
        "CommandLineArgs",
        "PPidHash",
        "Flags",
        "MonitoringFlags_Flags",
    ),
    "RansomwareDetections": (
        "DetectionGuid",
        "DetectionTime",
        "LastKnownGoodTime",
        "ProvisionalRemediationTime",
        "RemediationCompleteTime",
        "InstanceTime",
        "NextUSN",
        "ImpactedCBPNamespaces",
    ),
}

# Alternate spellings seen in the wild (matched case-insensitively in ``_table_info``).
_COLUMN_ALIASES: dict[str, dict[str, str]] = {
    "BackupProcessInfo": {
        "nextusn": "NextUSN",
        "automaticremovalpolicy": "AutomaticRemovalPolicy",
        "impactedcbpnamespaces": "ImpactedCBPNamespaces",
    },
    "BmProcessInfo": {
        "pid": "PID",
        "imagefilename": "ImageFileName",
        "cmdline": "CommandLineArgs",
        "commandlineargs": "CommandLineArgs",
        "ppidhash": "PPidHash",
        "monitoringflags": "MonitoringFlags_Flags",
        "monitoringflags_flags": "MonitoringFlags_Flags",
    },
    "FileLowFiAsync": {
        "sigseq": "SigSeq",
        "sigsha": "SigSha",
        "sigissync": "SigIsSync",
    },
    "ProcessBlockHistory": {
        "timestamp": "TimeStamp",
        "processpath": "ProcessPath",
        "targetpath": "TargetPath",
        "ruleid": "RuleId",
        "isaudit": "IsAudit",
        "processtaintreason": "ProcessTaintReason",
        "processintegrity": "ProcessIntegrity",
    },
    "RansomwareDetections": {
        "detectionguid": "DetectionGuid",
        "detectiontime": "DetectionTime",
        "lastknowngoodtime": "LastKnownGoodTime",
        "provisionalremediationtime": "ProvisionalRemediationTime",
        "remediationcompletetime": "RemediationCompleteTime",
        "instancetime": "InstanceTime",
        "nextusn": "NextUSN",
        "impactedcbpnamespaces": "ImpactedCBPNamespaces",
    },
}

_SCHEMA_TABLES = frozenset(
    {"sqlite_master", "sqlite_schema", "sqlite_temp_master", "sqlite_temp_schema"}
)
_SAFE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WAL_SUFFIXES = ("-wal", "~wal")

# Proposed defaults from the spec grill (overridable by env, all tested).
DEFAULT_MAX_DB_BYTES = 1 << 30
DEFAULT_MAX_WAL_BYTES = 1 << 30
DEFAULT_MAX_ROWS = 5_000_000
DEFAULT_MAX_TEXT_BYTES = 64 * 1024
# SQLite is allowed to return values up to this ceiling so we can truncate
# them in Python. Larger values fail the statement with a clear reason.
_SQLITE_LENGTH_CEILING = 1 << 20

_READ_ACTIONS = None  # filled lazily so tests can import without surprises


class MpEngineDbError(Exception):
    """Clean failure with a plain reason (no unhandled stack for callers)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass
class TableInfo:
    """One real (non-virtual) table the reader may SELECT."""

    canonical: str
    actual_name: str
    # canonical column → actual identifier present in the table
    columns: dict[str, str]
    missing: list[str]
    extra: list[str]


@dataclass
class ImageSchema:
    """What ``sqlite_master`` contained, after views/triggers/virtual tables."""

    tables: dict[str, TableInfo] = field(default_factory=dict)
    missing_tables: list[str] = field(default_factory=list)
    skipped_objects: list[dict[str, str]] = field(default_factory=list)
    integrity_check: str = ""


@dataclass
class RawRow:
    """One data row with canonical column names."""

    table: str
    row_id: int | None
    values: dict[str, Any]
    text_truncated: bool


def limits_from_env() -> dict[str, int]:
    """Caps used for this process. Invalid env values fall back to defaults."""
    return {
        "max_db_bytes": _env_int("MPENGINEDB_MAX_DB_BYTES", DEFAULT_MAX_DB_BYTES),
        "max_wal_bytes": _env_int("MPENGINEDB_MAX_WAL_BYTES", DEFAULT_MAX_WAL_BYTES),
        "max_rows": _env_int("MPENGINEDB_MAX_ROWS", DEFAULT_MAX_ROWS),
        "max_text_bytes": _env_int("MPENGINEDB_MAX_TEXT_BYTES", DEFAULT_MAX_TEXT_BYTES),
    }


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw, 10)
    except ValueError:
        return default
    if value < 1:
        return default
    return value


def refuse_hostile_path(path: Path) -> None:
    """Refuse symlink, UNC, and device-prefix paths before any read."""
    text = os.fspath(path)
    win = text.replace("/", "\\")
    if win.startswith("\\\\.\\") or win.startswith("\\\\?\\"):
        raise MpEngineDbError("refusing device-prefix path")
    if win.startswith("\\\\"):
        raise MpEngineDbError("refusing UNC path")
    try:
        st = path.lstat()
    except OSError as exc:
        raise MpEngineDbError(f"evidence path is not readable: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise MpEngineDbError("refusing symlink path")
    if not stat.S_ISREG(st.st_mode):
        raise MpEngineDbError("evidence path is not a regular file")


def enforce_size_cap(path: Path, cap: int, label: str) -> None:
    size = path.lstat().st_size
    if size > cap:
        raise MpEngineDbError(f"MpEngineDb {label} exceeds size cap ({size} > {cap})")


def find_wal(db: Path, *, max_wal_bytes: int) -> Path | None:
    """Return ``<db>-wal`` or else ``<db>~wal`` in the same directory.

    Case-insensitive. Never follows symlinks. A matching symlink sibling is
    refused rather than skipped.
    """
    parent = db.parent
    wanted = {(db.name + suffix).lower(): suffix for suffix in _WAL_SUFFIXES}
    found: dict[str, Path] = {}
    try:
        entries = list(parent.iterdir())
    except OSError as exc:
        raise MpEngineDbError(f"cannot list evidence directory: {exc.strerror or exc}") from exc
    for entry in entries:
        key = entry.name.lower()
        if key not in wanted:
            continue
        if entry.is_symlink():
            raise MpEngineDbError("refusing symlink WAL sibling")
        try:
            st = entry.lstat()
        except OSError as exc:
            raise MpEngineDbError(f"cannot stat WAL sibling: {exc.strerror or exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            continue
        found[key] = entry
    for suffix in _WAL_SUFFIXES:
        key = (db.name + suffix).lower()
        if key in found:
            enforce_size_cap(found[key], max_wal_bytes, "WAL")
            return found[key]
    return None


def _ro_uri(path: Path) -> str:
    # Do not Path.resolve(): that follows symlinks. The temp image is ours.
    # Percent-encode the path so ``?`` and ``#`` cannot truncate the URI.
    raw = path.as_posix()
    if not raw.startswith("/"):
        raw = "/" + raw
    return f"file:{quote(raw, safe='/')}?mode=ro&immutable=1"


def _quote_ident(name: str) -> str:
    if not _SAFE_IDENT.match(name):
        raise MpEngineDbError("refusing unexpected SQL identifier")
    return f'"{name}"'


@contextmanager
def connect_hardened(
    image: Path,
    *,
    attach: list[tuple[str, Path]] | None = None,
    max_text_bytes: int | None = None,
) -> Iterator[tuple[sqlite3.Connection, ImageSchema]]:
    """Open ``image`` read-only and install the authorizer after any ATTACH.

    Yields ``(connection, schema)``. The connection is closed on exit.
    """
    cap = max_text_bytes if max_text_bytes is not None else limits_from_env()["max_text_bytes"]
    conn = sqlite3.connect(_ro_uri(image), uri=True)
    conn.row_factory = sqlite3.Row
    try:
        schema = _prepare_connection(conn, attach or [], cap)
        yield conn, schema
    finally:
        conn.close()


def _prepare_connection(
    conn: sqlite3.Connection,
    attach: list[tuple[str, Path]],
    text_cap: int,
) -> ImageSchema:
    _set_limits(conn, text_cap)
    try:
        conn.enable_load_extension(False)
    except (AttributeError, sqlite3.Error):
        pass
    for schema_name, other in attach:
        if not _SAFE_IDENT.match(schema_name):
            raise MpEngineDbError("refusing attach schema name")
        conn.execute(f"ATTACH DATABASE ? AS {schema_name}", (_ro_uri(other),))
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
    except sqlite3.DatabaseError:
        pass
    conn.execute("PRAGMA query_only = ON")
    master = _read_master(conn)
    schema = _classify_master(conn, master)
    schema.integrity_check = _integrity_check(conn)
    readable = {info.actual_name for info in schema.tables.values()} | set(_SCHEMA_TABLES)
    _install_authorizer(conn, readable)
    return schema


def _set_limits(conn: sqlite3.Connection, text_cap: int) -> None:
    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, max(text_cap, _SQLITE_LENGTH_CEILING))
    conn.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 100_000)
    conn.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 128)
    conn.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 32)
    conn.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 4)
    # One extra database so a provenance ATTACH can run before the authorizer.
    conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 2)


def _read_master(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    try:
        return list(conn.execute("SELECT name, type, sql FROM sqlite_master"))
    except sqlite3.DatabaseError as exc:
        raise MpEngineDbError("MpEngineDb sqlite_master is unreadable") from exc


def _object_kind(type_name: str, sql: str | None) -> str:
    kind = (type_name or "").lower()
    if kind == "view":
        return "view"
    if kind == "trigger":
        return "trigger"
    if kind == "table" and sql and re.search(r"(?i)\bvirtual\b", sql):
        return "virtual"
    if kind == "table":
        return "table"
    return kind or "other"


def _classify_master(conn: sqlite3.Connection, rows: list[sqlite3.Row]) -> ImageSchema:
    schema = ImageSchema()
    real_names: dict[str, str] = {}
    for row in rows:
        name = str(row["name"] or "")
        kind = _object_kind(str(row["type"] or ""), row["sql"])
        if kind != "table":
            if kind in {"view", "trigger", "virtual"}:
                schema.skipped_objects.append({"name": name, "kind": kind})
            continue
        if not _SAFE_IDENT.match(name):
            schema.skipped_objects.append({"name": name, "kind": "unsafe-name"})
            continue
        real_names[name.lower()] = name
    for canonical in TARGET_TABLES:
        actual = real_names.get(canonical.lower())
        if actual is None:
            schema.missing_tables.append(canonical)
            continue
        info = _table_info(conn, canonical, actual)
        schema.tables[canonical] = info
    return schema


def _table_info(conn: sqlite3.Connection, canonical: str, actual: str) -> TableInfo:
    quoted = _quote_ident(actual)
    try:
        cols = list(conn.execute(f"PRAGMA table_xinfo({quoted})"))
        use_hidden = True
    except sqlite3.DatabaseError:
        cols = list(conn.execute(f"PRAGMA table_info({quoted})"))
        use_hidden = False
    present: dict[str, str] = {}
    extras: list[str] = []
    expected = {name.lower(): name for name in EXPECTED_COLUMNS[canonical]}
    aliases = _COLUMN_ALIASES.get(canonical, {})
    seen_expected: set[str] = set()
    for col in cols:
        col_name = str(col["name"] if isinstance(col, sqlite3.Row) else col[1])
        hidden = 0
        if use_hidden:
            try:
                hidden = int(col["hidden"])
            except (KeyError, TypeError, ValueError):
                hidden = int(col[6]) if len(col) > 6 else 0
        # 2 = virtual generated, 3 = stored generated. Never evaluate those.
        if hidden >= 2:
            extras.append(col_name)
            continue
        key = col_name.lower()
        canon: str | None = None
        alias_target = aliases.get(key)
        if alias_target and alias_target in EXPECTED_COLUMNS[canonical]:
            canon = alias_target
        elif key in expected:
            canon = expected[key]
        if canon and _SAFE_IDENT.match(col_name):
            present[canon] = col_name
            seen_expected.add(canon)
        else:
            extras.append(col_name)
    missing = [name for name in EXPECTED_COLUMNS[canonical] if name not in seen_expected]
    return TableInfo(
        canonical=canonical,
        actual_name=actual,
        columns=present,
        missing=missing,
        extra=extras,
    )


def _integrity_check(conn: sqlite3.Connection) -> str:
    try:
        rows = conn.execute("PRAGMA integrity_check").fetchmany(8)
    except sqlite3.DatabaseError as exc:
        return f"integrity_check failed: {exc}"
    if not rows:
        return "integrity_check returned no rows"
    parts = [str(row[0]) for row in rows]
    if parts == ["ok"]:
        return "ok"
    return "; ".join(parts)[:500]


def _install_authorizer(conn: sqlite3.Connection, readable: set[str]) -> None:
    allowed = frozenset(readable)
    select_code = sqlite3.SQLITE_SELECT
    read_code = sqlite3.SQLITE_READ
    function_code = sqlite3.SQLITE_FUNCTION
    transaction_code = sqlite3.SQLITE_TRANSACTION
    ok = sqlite3.SQLITE_OK
    deny = sqlite3.SQLITE_DENY

    def authorizer(
        action: int,
        arg1: str | bytes | None,
        arg2: str | bytes | None,
        db_name: str | bytes | None,
        source: str | bytes | None,
    ) -> int:
        del arg2, db_name, source
        if action in (select_code, transaction_code, function_code):
            return ok
        table = arg1.decode("utf-8", "replace") if isinstance(arg1, bytes) else (arg1 or "")
        if action == read_code and table in allowed:
            return ok
        return deny

    # sqlite3 stores the callback on the connection; do not setattr
    # (Connection has no instance dict on this interpreter).
    conn.set_authorizer(authorizer)  # type: ignore[attr-defined]


def _cap_value(value: Any, cap: int) -> tuple[Any, bool]:
    if isinstance(value, str):
        raw = value.encode("utf-8")
        if len(raw) <= cap:
            return value, False
        return raw[:cap].decode("utf-8", errors="ignore"), True
    if isinstance(value, memoryview):
        value = bytes(value)
    if isinstance(value, bytes):
        if len(value) <= cap:
            return value, False
        return value[:cap], True
    return value, False


def read_table(
    conn: sqlite3.Connection,
    info: TableInfo,
    *,
    max_rows: int,
    max_text_bytes: int,
) -> list[RawRow]:
    """SELECT the allow-listed columns. Stops if the row cap is exceeded."""
    if not info.columns and info.missing:
        return []
    select_cols = ["rowid AS _rowid"]
    canon_order = [name for name in EXPECTED_COLUMNS[info.canonical] if name in info.columns]
    for canon in canon_order:
        select_cols.append(_quote_ident(info.columns[canon]))
    sql = f"SELECT {', '.join(select_cols)} FROM {_quote_ident(info.actual_name)}"
    try:
        cursor = conn.execute(sql)
    except sqlite3.DatabaseError as exc:
        message = str(exc).lower()
        if "rowid" in message:
            return _read_without_rowid(conn, info, canon_order, max_rows, max_text_bytes)
        if "too big" in message or "string or blob" in message:
            raise MpEngineDbError(
                f"MpEngineDb value exceeds length ceiling on {info.canonical}"
            ) from exc
        raise MpEngineDbError(f"MpEngineDb cannot read {info.canonical}: {exc}") from exc
    return _collect_rows(cursor, info.canonical, canon_order, max_rows, max_text_bytes, with_rowid=True)


def _read_without_rowid(
    conn: sqlite3.Connection,
    info: TableInfo,
    canon_order: list[str],
    max_rows: int,
    max_text_bytes: int,
) -> list[RawRow]:
    select_cols = [_quote_ident(info.columns[name]) for name in canon_order]
    if not select_cols:
        return []
    sql = f"SELECT {', '.join(select_cols)} FROM {_quote_ident(info.actual_name)}"
    try:
        cursor = conn.execute(sql)
    except sqlite3.DatabaseError as exc:
        raise MpEngineDbError(f"MpEngineDb cannot read {info.canonical}: {exc}") from exc
    return _collect_rows(
        cursor, info.canonical, canon_order, max_rows, max_text_bytes, with_rowid=False
    )


def _collect_rows(
    cursor: sqlite3.Cursor,
    table: str,
    canon_order: list[str],
    max_rows: int,
    max_text_bytes: int,
    *,
    with_rowid: bool,
) -> list[RawRow]:
    rows: list[RawRow] = []
    for index, raw in enumerate(cursor, start=1):
        if index > max_rows:
            raise MpEngineDbError(f"MpEngineDb row cap exceeded for {table} ({max_rows})")
        truncated = False
        if with_rowid:
            row_id = raw[0]
            if isinstance(row_id, int) and not isinstance(row_id, bool):
                row_id_value: int | None = row_id
            else:
                row_id_value = None
            payload = list(raw)[1:]
        else:
            row_id_value = None
            payload = list(raw)
        values: dict[str, Any] = {}
        for canon, value in zip(canon_order, payload, strict=True):
            capped, did = _cap_value(value, max_text_bytes)
            truncated = truncated or did
            values[canon] = capped
        rows.append(
            RawRow(table=table, row_id=row_id_value, values=values, text_truncated=truncated)
        )
    return rows
