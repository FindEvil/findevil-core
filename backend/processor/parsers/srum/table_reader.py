"""ESE table-reader seam for SRUM.

This is the **only** SRUM module that imports ``pyesedb``. Parser logic and
unit tests consume rows as plain dicts so a future FE ESE reader can swap in.
"""

from __future__ import annotations

import logging
import os
import struct
from pathlib import Path
from typing import Any, Iterator

logger = logging.getLogger(__name__)

ESE_MAGIC = bytes.fromhex("efcdab89")
# libyal ESE file header: Database state at offset 52 (uint32 LE).
DB_STATE_OFFSET = 52
JET_DBSTATE_DIRTY_SHUTDOWN = 2
JET_DBSTATE_CLEAN_SHUTDOWN = 3

REASON_EMPTY = "SRUDB.dat is empty"
REASON_TRUNCATED = "SRUDB.dat is truncated (header shorter than 16 bytes)"
REASON_NOT_ESE = "SRUDB.dat is not an ESE database"
REASON_UNOPENABLE = "SRUDB.dat has an ESE header but could not be opened"


class SrumOpenError(Exception):
    """Deterministic SRUM open/validate failure with a readable reason."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def header_looks_like_ese(header: bytes) -> bool:
    """True when bytes match the ESE signature used by Find Evil Core routing or a real EDB."""
    if len(header) < 4:
        return False
    if header.startswith(ESE_MAGIC):
        return True
    # Real ESE databases place the signature at offset 4 (checksum occupies 0–3).
    return len(header) >= 8 and header[4:8] == ESE_MAGIC


def read_header_db_state(header: bytes) -> str:
    """Return ``clean``, ``dirty``, or ``unknown`` from the ESE file header."""
    if len(header) < DB_STATE_OFFSET + 4:
        return "unknown"
    state = struct.unpack_from("<I", header, DB_STATE_OFFSET)[0]
    if state == JET_DBSTATE_CLEAN_SHUTDOWN:
        return "clean"
    if state == JET_DBSTATE_DIRTY_SHUTDOWN:
        return "dirty"
    return "unknown"


def validate_srum_path(path: str | Path) -> tuple[bytes, str]:
    """Pre-open checks for empty / truncated / non-ESE files.

    Returns ``(header_bytes, db_state)``. Raises :class:`SrumOpenError` with a
    distinct reason for each failure mode.
    """
    file_path = Path(path)
    try:
        size = os.path.getsize(file_path)
    except OSError as exc:
        raise SrumOpenError(f"Error accessing SRUDB.dat: {exc}") from exc

    if size == 0:
        raise SrumOpenError(REASON_EMPTY)
    # A 16-byte (or smaller) file cannot hold a usable ESE header page.
    if size <= 16:
        raise SrumOpenError(REASON_TRUNCATED)

    try:
        with open(file_path, "rb") as handle:
            header = handle.read(64)
    except OSError as exc:
        raise SrumOpenError(f"Error accessing SRUDB.dat: {exc}") from exc

    if len(header) <= 16:
        raise SrumOpenError(REASON_TRUNCATED)
    if not header_looks_like_ese(header):
        raise SrumOpenError(REASON_NOT_ESE)

    return header, read_header_db_state(header)


def _column_name(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw)


def _table_name(raw: Any) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return str(raw)


def _cell_value(record: Any, column_index: int) -> Any:
    """Read one cell; prefer raw bytes for binary blobs, else typed data."""
    try:
        data = record.get_value_data(column_index)
    except Exception:
        data = None
    if data is not None:
        return data
    for getter in ("get_value_data_as_integer", "get_value_data_as_floating_point"):
        method = getattr(record, getter, None)
        if method is None:
            continue
        try:
            return method(column_index)
        except Exception:
            continue
    return None


class TableReader:
    """Thin wrapper around an open ``pyesedb.file`` for named-table row iteration."""

    def __init__(self, path: str | Path, *, db_state: str = "unknown", _esedb: Any = None):
        self.path = Path(path)
        self.db_state = db_state
        self._esedb = _esedb
        self._closed = False

    def table_names(self) -> list[str]:
        names: list[str] = []
        if self._esedb is None:
            return names
        for index in range(self._esedb.get_number_of_tables()):
            table = self._esedb.get_table(index)
            names.append(_table_name(table.get_name()))
        return names

    def iter_rows(self, table_name: str) -> Iterator[dict[str, Any]]:
        """Yield one dict per record keyed by column name (case-preserving)."""
        if self._esedb is None:
            return
        target = table_name.casefold()
        matched = None
        for index in range(self._esedb.get_number_of_tables()):
            table = self._esedb.get_table(index)
            if _table_name(table.get_name()).casefold() == target:
                matched = table
                break
        if matched is None:
            return

        n_cols = matched.get_number_of_columns()
        n_records = matched.get_number_of_records()
        if n_records == 0 or n_cols == 0:
            return

        first = matched.get_record(0)
        col_names = [_column_name(first.get_column_name(c)) for c in range(n_cols)]
        for record_index in range(n_records):
            record = matched.get_record(record_index)
            row: dict[str, Any] = {}
            for column_index, name in enumerate(col_names):
                row[name] = _cell_value(record, column_index)
            yield row

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._esedb is None:
            return
        try:
            self._esedb.close()
        except Exception:
            logger.debug("pyesedb close failed for %s", self.path, exc_info=True)

    def __enter__(self) -> TableReader:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def open_table_reader(path: str | Path) -> TableReader:
    """Validate the file and open it with pyesedb. Sole pyesedb import site."""
    header, db_state = validate_srum_path(path)
    try:
        import pyesedb
    except ImportError as exc:
        raise SrumOpenError(REASON_UNOPENABLE) from exc

    esedb = pyesedb.file()
    try:
        esedb.open(str(path))
    except Exception as exc:
        try:
            esedb.close()
        except Exception:
            logger.debug("pyesedb close after failed open for %s", path, exc_info=True)
        raise SrumOpenError(REASON_UNOPENABLE) from exc

    return TableReader(path, db_state=db_state, _esedb=esedb)


def table_reader_from_rows(
    rows_by_table: dict[str, list[dict[str, Any]]],
    *,
    db_state: str = "clean",
    path: str | Path = "synthetic-SRUDB.dat",
) -> TableReader:
    """Build a seam-compatible reader from hand-built rows (unit tests only)."""

    class _SyntheticReader(TableReader):
        def __init__(self) -> None:
            super().__init__(path, db_state=db_state, _esedb=None)
            self._rows = {name: list(rows) for name, rows in rows_by_table.items()}

        def table_names(self) -> list[str]:
            return list(self._rows.keys())

        def iter_rows(self, table_name: str) -> Iterator[dict[str, Any]]:
            target = table_name.casefold()
            for name, rows in self._rows.items():
                if name.casefold() == target:
                    yield from rows
                    return

    return _SyntheticReader()
