"""WAL row provenance: compare merged image rows to a base-only image (spec 5.3 step 6)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ...document_id import hashed_document_id
from .reader import ImageSchema, connect_hardened, read_table


def _row_fingerprint(values: dict[str, Any]) -> tuple[Any, ...]:
    items: list[tuple[str, Any]] = []
    for key in sorted(values):
        value = values[key]
        if isinstance(value, memoryview):
            value = bytes(value)
        items.append((key, value))
    return tuple(items)


def row_values_fingerprint_hex(values: dict[str, Any]) -> str:
    """Stable digest for a row without SQLite ``rowid`` (document ids, comparisons)."""
    return hashed_document_id(_row_fingerprint(values))


def build_provenance_map(
    merged_image: Path,
    base_image: Path,
    schema: ImageSchema,
    *,
    max_rows: int,
    max_text_bytes: int,
) -> dict[tuple[str, int], str]:
    """Return ``(canonical_table, row_id)`` → ``db`` / ``wal-only`` / ``wal-modified``."""
    with connect_hardened(merged_image, max_text_bytes=max_text_bytes) as (merged_conn, merged_schema):
        with connect_hardened(base_image, max_text_bytes=max_text_bytes) as (base_conn, base_schema):
            result: dict[tuple[str, int], str] = {}
            for canonical, info in merged_schema.tables.items():
                if canonical not in schema.tables:
                    continue
                merged_rows = read_table(
                    merged_conn,
                    info,
                    max_rows=max_rows,
                    max_text_bytes=max_text_bytes,
                )
                base_info = base_schema.tables.get(canonical)
                if base_info is None:
                    for row in merged_rows:
                        if row.row_id is not None:
                            result[(canonical, row.row_id)] = "wal-only"
                    continue
                base_rows = read_table(
                    base_conn,
                    base_info,
                    max_rows=max_rows,
                    max_text_bytes=max_text_bytes,
                )
                base_by_id = {
                    row.row_id: _row_fingerprint(row.values)
                    for row in base_rows
                    if row.row_id is not None
                }
                for row in merged_rows:
                    if row.row_id is None:
                        continue
                    key = (canonical, row.row_id)
                    base_fp = base_by_id.get(row.row_id)
                    if base_fp is None:
                        result[key] = "wal-only"
                    elif base_fp != _row_fingerprint(row.values):
                        result[key] = "wal-modified"
                    else:
                        result[key] = "db"
            return result


def provenance_for_row(
    table: str,
    row_id: int | None,
    *,
    wal_contributed: bool,
    provenance_map: dict[tuple[str, int], str],
) -> str:
    if not wal_contributed:
        return "db"
    if row_id is None:
        return "unknown"
    return provenance_map.get((table, row_id), "db")


__all__ = ["build_provenance_map", "provenance_for_row", "row_values_fingerprint_hex"]
