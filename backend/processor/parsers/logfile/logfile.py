#!/usr/bin/env python3
"""NTFS $LogFile parser → OCSF 1.7.0 File System Activity (class_uid 1001).

Decodes a standalone $LogFile with dfir_ntfs. Does not require $MFT at parse time.
Emits allow-listed redo operations only; $I30 directory-index payloads are kept.
"""

from __future__ import annotations

import argparse
import json
import logging
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

OCSF_CLASS_UID_FILE_ACTIVITY = 1001
OCSF_CATEGORY_UID_SYSTEM_ACTIVITY = 1
OCSF_SEVERITY_ID_INFORMATIONAL = 1
OCSF_VERSION = "1.7.0"
PRODUCT_NAME = "FindEvil LogFile Parser"
PRODUCT_VERSION = "1.0"
MAX_NAMES_PER_OP = 20

MFT_ENTRY_MASK = 0xFFFFFFFFFFFF
FILE_ATTR_DIRECTORY = 0x10
FRS_FLAG_DIRECTORY = 0x02
ATTR_STANDARD_INFORMATION = 0x10
ATTR_FILE_NAME = 0x30
ATTR_END = 0xFFFFFFFF
FILE_NAME_MIN_SIZE = 0x42
INDEX_ENTRY_HEADER_SIZE = 16
# FILETIME 100ns ticks → Unix ms. Sanity window ~1990-01-01 .. 2100-01-01.
FILETIME_UNIX_EPOCH_MS = 11_644_473_600_000
FILETIME_MIN_UNIX_MS = 631_152_000_000
FILETIME_MAX_UNIX_MS = 4_102_444_800_000

CREATE_OPS = frozenset(
    {
        "InitializeFileRecordSegment",
        "CreateAttribute",
        "AddIndexEntryRoot",
        "AddIndexEntryAllocation",
    }
)
UPDATE_OPS = frozenset(
    {
        "UpdateResidentValue",
        "UpdateNonresidentValue",
        "UpdateFileNameRoot",
        "UpdateFileNameAllocation",
        "WriteEndOfIndexBuffer",
        "SetNewAttributeSizes",
    }
)
DELETE_OPS = frozenset(
    {
        "DeallocateFileRecordSegment",
        "DeleteAttribute",
        "DeleteIndexEntryRoot",
        "DeleteIndexEntryAllocation",
    }
)
INDEX_OPS = frozenset(
    {
        "AddIndexEntryRoot",
        "AddIndexEntryAllocation",
        "DeleteIndexEntryRoot",
        "DeleteIndexEntryAllocation",
        "UpdateFileNameRoot",
        "UpdateFileNameAllocation",
        "WriteEndOfIndexBuffer",
    }
)
ALLOWED_REDO_OPS = frozenset(
    {
        "InitializeFileRecordSegment",
        "DeallocateFileRecordSegment",
        "CreateAttribute",
        "DeleteAttribute",
        "AddIndexEntryRoot",
        "AddIndexEntryAllocation",
        "DeleteIndexEntryRoot",
        "DeleteIndexEntryAllocation",
        "UpdateFileNameRoot",
        "UpdateFileNameAllocation",
        "WriteEndOfIndexBuffer",
        "UpdateResidentValue",
    }
)
DROP_REDO_OPS = frozenset(
    {
        "SetBitsInNonresidentBitMap",
        "ClearBitsInNonresidentBitMap",
        "ForgetTransaction",
        "UpdateMappingPairs",
        "OpenAttributeTableDump",
        "AttributeNamesDump",
        "DirtyPageTableDump",
        "TransactionTableDump",
        "Noop",
        "PrepareTransaction",
        "CommitTransaction",
    }
)

# Win32 / Win32+DOS / POSIX before 8.3.
_NAME_TYPE_RANK = {1: 0, 3: 1, 0: 2, 2: 3}


@dataclass(frozen=True)
class RecoveredName:
    """One recoverable $FILE_NAME / $I30 index name plus join keys."""

    name: str
    name_type: int | None = None
    flags: int | None = None
    size: int | None = None
    created_ms: int | None = None
    modified_ms: int | None = None
    accessed_ms: int | None = None
    mft_modified_ms: int | None = None
    parent_entry: int | None = None
    parent_seq: int | None = None
    child_entry: int | None = None
    child_seq: int | None = None


@dataclass
class LogicalLogRecord:
    """Decoder-independent log transaction used to build OCSF documents."""

    lsn: int
    redo_operation: str
    undo_operation: str | None = None
    redo_data: bytes = b""
    undo_data: bytes = b""
    transaction_id: int | None = None
    target_vcn: int | None = None
    record_offset: int | None = None
    attribute_offset: int | None = None
    frs_entry: int | None = None
    frs_seq: int | None = None
    oat_file_reference: int | None = None
    oat_attribute_name: str | None = None
    frs_is_directory: bool | None = None


def split_packed_frn(packed: int) -> tuple[int, int]:
    """Return (entry, sequence) from a packed NTFS file reference."""
    value = int(packed) & 0xFFFFFFFFFFFFFFFF
    return value & MFT_ENTRY_MASK, (value >> 48) & 0xFFFF


def format_reference_number(entry: int, seq: int) -> str:
    """USN/MFT-compatible ``entry-sequence`` join key."""
    return f"{int(entry)}-{int(seq)}"


def format_parent_reference(entry: int, seq: int | None = None) -> str:
    """Parent FRS string; sequence omitted when unknown."""
    if seq is None:
        return str(int(entry))
    return f"{int(entry)}-{int(seq)}"


def filetime_to_unix_ms(filetime: int) -> int | None:
    """Convert Windows FILETIME to Unix milliseconds, or None if invalid."""
    if not filetime or filetime < 0:
        return None
    unix_ms = filetime // 10_000 - FILETIME_UNIX_EPOCH_MS
    if unix_ms < FILETIME_MIN_UNIX_MS or unix_ms > FILETIME_MAX_UNIX_MS:
        return None
    return int(unix_ms)


def flags_to_type_id(flags: int | None, *, frs_is_directory: bool | None = None) -> int:
    """Map FILE_NAME / FRS flags to OCSF file.type_id (0/1/2)."""
    if flags is not None:
        if flags & FILE_ATTR_DIRECTORY:
            return 2
        return 1
    if frs_is_directory is True:
        return 2
    if frs_is_directory is False:
        return 1
    return 0


def preferred_time_ms(name: RecoveredName) -> int | None:
    """REQ-040: modified, else created, else accessed, else MFT-modified."""
    for value in (
        name.modified_ms,
        name.created_ms,
        name.accessed_ms,
        name.mft_modified_ms,
    ):
        if value:
            return value
    return None


def redo_operation_to_activity_id(redo_operation: str) -> int:
    """Map NTFS redo op name to OCSF File System Activity activity_id."""
    if redo_operation in CREATE_OPS:
        return 1
    if redo_operation in UPDATE_OPS:
        return 3
    if redo_operation in DELETE_OPS:
        return 4
    return 99


def should_emit(redo_operation: str, recovered_names: list[RecoveredName]) -> bool:
    """True when this redo op should become one or more search documents."""
    if redo_operation in DROP_REDO_OPS:
        return False
    if redo_operation not in ALLOWED_REDO_OPS:
        return False
    if redo_operation == "UpdateResidentValue" and not recovered_names:
        return False
    return True


def _is_clean_name(name: str) -> bool:
    if not name or name.startswith("\x00"):
        return False
    if any(ord(ch) < 32 and ch not in "\t" for ch in name):
        return False
    return any(ch.isalnum() or ch in "._$- " for ch in name)


def parse_file_name_at(buf: bytes, offset: int = 0) -> RecoveredName | None:
    """Parse a $FILE_NAME stream (no attribute header) at ``offset``."""
    if offset < 0 or offset + FILE_NAME_MIN_SIZE > len(buf):
        return None
    try:
        (
            parent_packed,
            created,
            modified,
            mft_modified,
            accessed,
            _allocated,
            real_size,
            flags,
            _ea,
            name_len,
            name_type,
        ) = struct.unpack_from("<Q4QQQIIBB", buf, offset)
    except struct.error:
        return None
    if name_len < 1 or name_len > 255 or name_type > 3:
        return None
    name_bytes_len = name_len * 2
    name_start = offset + FILE_NAME_MIN_SIZE
    name_end = name_start + name_bytes_len
    if name_end > len(buf):
        return None
    try:
        name = buf[name_start:name_end].decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    if "\x00" in name:
        name = name.split("\x00", 1)[0]
    name = name.strip()
    if not _is_clean_name(name):
        return None
    parent_entry, parent_seq = split_packed_frn(parent_packed)
    return RecoveredName(
        name=name,
        name_type=int(name_type),
        flags=int(flags),
        size=int(real_size) if real_size >= 0 else None,
        created_ms=filetime_to_unix_ms(created),
        modified_ms=filetime_to_unix_ms(modified),
        accessed_ms=filetime_to_unix_ms(accessed),
        mft_modified_ms=filetime_to_unix_ms(mft_modified),
        parent_entry=parent_entry,
        parent_seq=parent_seq,
    )


def parse_index_entry_at(buf: bytes, offset: int = 0) -> RecoveredName | None:
    """Parse an $I30 INDEX_ENTRY (child FRN + $FILE_NAME stream)."""
    if offset < 0 or offset + INDEX_ENTRY_HEADER_SIZE + FILE_NAME_MIN_SIZE > len(buf):
        return None
    try:
        child_packed, entry_len, stream_len, _flags, _reserved = struct.unpack_from(
            "<QHHHH", buf, offset
        )
    except struct.error:
        return None
    if stream_len < FILE_NAME_MIN_SIZE or entry_len < INDEX_ENTRY_HEADER_SIZE + stream_len:
        return None
    if offset + INDEX_ENTRY_HEADER_SIZE + stream_len > len(buf):
        return None
    recovered = parse_file_name_at(buf, offset + INDEX_ENTRY_HEADER_SIZE)
    if recovered is None:
        return None
    child_entry, child_seq = split_packed_frn(child_packed)
    return RecoveredName(
        name=recovered.name,
        name_type=recovered.name_type,
        flags=recovered.flags,
        size=recovered.size,
        created_ms=recovered.created_ms,
        modified_ms=recovered.modified_ms,
        accessed_ms=recovered.accessed_ms,
        mft_modified_ms=recovered.mft_modified_ms,
        parent_entry=recovered.parent_entry,
        parent_seq=recovered.parent_seq,
        child_entry=child_entry,
        child_seq=child_seq,
    )


def recover_names_from_blob(buf: bytes | None) -> list[RecoveredName]:
    """Recover $FILE_NAME / $I30 names from redo or undo bytes."""
    if not buf:
        return []
    found: list[RecoveredName] = []
    seen: set[tuple[str, int | None]] = set()

    def _add(item: RecoveredName | None) -> None:
        if item is None:
            return
        key = (item.name, item.name_type)
        if key in seen:
            return
        seen.add(key)
        found.append(item)

    _add(parse_index_entry_at(buf, 0))
    _add(parse_file_name_at(buf, 0))

    offset = 0
    while offset + FILE_NAME_MIN_SIZE <= len(buf) and len(found) < MAX_NAMES_PER_OP:
        _add(parse_index_entry_at(buf, offset))
        _add(parse_file_name_at(buf, offset))
        offset += 8
    return found


def _parse_frs_header(buf: bytes) -> tuple[int | None, bool | None]:
    """Return (sequence_number, is_directory) from a FILE record segment."""
    if len(buf) < 0x18:
        return None, None
    sig = buf[0:4]
    if sig not in (b"FILE", b"BAAD"):
        return None, None
    seq = struct.unpack_from("<H", buf, 0x10)[0]
    flags = struct.unpack_from("<H", buf, 0x16)[0]
    return int(seq), bool(flags & FRS_FLAG_DIRECTORY)


def recover_file_names_from_frs(buf: bytes) -> list[RecoveredName]:
    """Walk resident attributes in an FRS blob for $FILE_NAME values."""
    if len(buf) < 0x18 or buf[0:4] not in (b"FILE", b"BAAD"):
        return []
    first_attr = struct.unpack_from("<H", buf, 0x14)[0]
    offset = first_attr if first_attr >= 0x18 else 0x38
    names: list[RecoveredName] = []
    while offset + 16 <= len(buf):
        attr_type, attr_len = struct.unpack_from("<II", buf, offset)
        if attr_type == ATTR_END or attr_len < 16:
            break
        if offset + attr_len > len(buf):
            break
        non_resident = buf[offset + 8]
        if attr_type == ATTR_FILE_NAME and non_resident == 0:
            value_len, value_off = struct.unpack_from("<IH", buf, offset + 0x10)
            start = offset + value_off
            recovered = parse_file_name_at(buf[start : start + value_len], 0)
            if recovered is not None:
                names.append(recovered)
        offset += attr_len
    return names


def merge_recovered_names(*groups: Iterable[RecoveredName]) -> list[RecoveredName]:
    """Dedupe names (prefer Win32), cap at MAX_NAMES_PER_OP."""
    by_name: dict[str, RecoveredName] = {}
    for group in groups:
        for item in group:
            existing = by_name.get(item.name)
            if existing is None:
                by_name[item.name] = item
                continue
            new_rank = _NAME_TYPE_RANK.get(item.name_type or 99, 9)
            old_rank = _NAME_TYPE_RANK.get(existing.name_type or 99, 9)
            if new_rank < old_rank:
                by_name[item.name] = item
    ranked = sorted(
        by_name.values(),
        key=lambda n: (_NAME_TYPE_RANK.get(n.name_type or 99, 9), n.name.lower()),
    )
    return ranked[:MAX_NAMES_PER_OP]


def _oat_attribute_is_i30(name: str | None) -> bool:
    if not name:
        return False
    cleaned = name.strip("\x00").strip()
    return cleaned.upper() in {"$I30", "I30"}


def records_from_logical(logical: LogicalLogRecord) -> list[dict[str, Any]]:
    """Build zero or more OCSF documents from a logical NTFS log transaction."""
    redo_names = recover_names_from_blob(logical.redo_data)
    undo_names = recover_names_from_blob(logical.undo_data)
    frs_names = recover_file_names_from_frs(logical.redo_data) + recover_file_names_from_frs(
        logical.undo_data
    )
    recovered = merge_recovered_names(redo_names, undo_names, frs_names)
    if not should_emit(logical.redo_operation, recovered):
        return []

    frs_seq, frs_is_dir = _parse_frs_header(logical.redo_data)
    if frs_seq is None:
        frs_seq, frs_is_dir = _parse_frs_header(logical.undo_data)
    if logical.frs_seq is not None:
        frs_seq = logical.frs_seq
    if logical.frs_is_directory is not None:
        frs_is_dir = logical.frs_is_directory

    oat_parent_entry = oat_parent_seq = None
    if logical.oat_file_reference is not None:
        oat_parent_entry, oat_parent_seq = split_packed_frn(logical.oat_file_reference)

    is_index = logical.redo_operation in INDEX_OPS or _oat_attribute_is_i30(
        logical.oat_attribute_name
    )
    target_attribute = None
    if is_index or _oat_attribute_is_i30(logical.oat_attribute_name):
        target_attribute = "$I30"
    elif logical.oat_attribute_name:
        cleaned = logical.oat_attribute_name.strip("\x00").strip()
        if cleaned:
            target_attribute = cleaned

    if not recovered:
        recovered = [
            RecoveredName(
                name="",
                child_entry=logical.frs_entry,
                child_seq=frs_seq,
                parent_entry=(oat_parent_entry or logical.frs_entry) if is_index else None,
                parent_seq=oat_parent_seq if is_index else None,
            )
        ]

    docs: list[dict[str, Any]] = []
    for item in recovered:
        child_entry = item.child_entry
        child_seq = item.child_seq
        if child_entry is None and not is_index:
            child_entry = logical.frs_entry
            if child_seq is None:
                child_seq = frs_seq
        parent_entry = item.parent_entry
        parent_seq = item.parent_seq
        if parent_entry is None and is_index:
            parent_entry = oat_parent_entry if oat_parent_entry is not None else logical.frs_entry
            parent_seq = oat_parent_seq if oat_parent_entry is not None else None

        activity_id = redo_operation_to_activity_id(logical.redo_operation)
        type_id = flags_to_type_id(item.flags, frs_is_directory=frs_is_dir)
        unmapped: dict[str, Any] = {
            "lsn": logical.lsn,
            "redo_operation": logical.redo_operation,
            "source": "logfile",
        }
        if logical.undo_operation:
            unmapped["undo_operation"] = logical.undo_operation
        if target_attribute:
            unmapped["target_attribute"] = target_attribute
        if logical.transaction_id is not None:
            unmapped["transaction_id"] = logical.transaction_id
        if logical.target_vcn is not None:
            unmapped["target_vcn"] = logical.target_vcn
        if logical.record_offset is not None:
            unmapped["record_offset"] = logical.record_offset
        if logical.attribute_offset is not None:
            unmapped["attribute_offset"] = logical.attribute_offset
        if item.flags is not None:
            unmapped["fileAttributes"] = str(item.flags)
        if item.name_type is not None:
            unmapped["name_type"] = item.name_type
        if child_entry is not None:
            unmapped["mftEntryNumber"] = child_entry
        if child_seq is not None:
            unmapped["mftSeqNumber"] = child_seq
        if child_entry is not None and child_seq is not None:
            unmapped["reference_number"] = format_reference_number(child_entry, child_seq)
        if parent_entry is not None:
            unmapped["pMftEntryNumber"] = parent_entry
            unmapped["parent_reference_number"] = format_parent_reference(
                parent_entry, parent_seq
            )
            if parent_seq is not None:
                unmapped["pMftSeqNumber"] = parent_seq

        file_obj: dict[str, Any] = {"type_id": type_id}
        if item.name:
            file_obj["name"] = item.name
            file_obj["path"] = item.name
        if item.size is not None:
            file_obj["size"] = item.size
        if item.created_ms:
            file_obj["created_time"] = item.created_ms
        if item.modified_ms:
            file_obj["modified_time"] = item.modified_ms
        if item.accessed_ms:
            file_obj["accessed_time"] = item.accessed_ms

        ocsf: dict[str, Any] = {
            "class_uid": OCSF_CLASS_UID_FILE_ACTIVITY,
            "type_uid": OCSF_CLASS_UID_FILE_ACTIVITY * 100 + activity_id,
            "activity_id": activity_id,
            "category_uid": OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
            "severity_id": OCSF_SEVERITY_ID_INFORMATIONAL,
            "file": file_obj,
            "device": {"name": "unknown", "type_id": 0},
            "unmapped": unmapped,
            "metadata": {
                "version": OCSF_VERSION,
                "product": {"name": PRODUCT_NAME, "version": PRODUCT_VERSION},
                "profiles": ["host"],
            },
        }
        time_ms = preferred_time_ms(item)
        if time_ms:
            ocsf["time"] = time_ms
        docs.append(ocsf)
    return docs


def _require_dfir_ntfs():
    """Import dfir_ntfs LogFile APIs or fail with a clear error (REQ-004)."""
    try:
        from dfir_ntfs.LogFile import (  # type: ignore
            LogFileParser,
            NTFSLogRecord,
            ResolveNTFSOperation,
        )
    except ImportError as exc:
        raise RuntimeError(
            "dfir_ntfs is required to parse NTFS $LogFile. Install "
            "dfir-ntfs from https://github.com/msuhanov/dfir_ntfs "
            "(git+https://github.com/msuhanov/dfir_ntfs.git)."
        ) from exc
    return LogFileParser, NTFSLogRecord, ResolveNTFSOperation


def logical_from_ntfs_log_record(record: Any, resolve_op) -> LogicalLogRecord:
    """Adapt a dfir_ntfs NTFSLogRecord to LogicalLogRecord."""
    redo_code = record.get_redo_operation()
    undo_code = record.get_undo_operation()
    redo_name = resolve_op(redo_code)
    undo_name = resolve_op(undo_code)
    frs_entry = None
    try:
        frs_entry = record.calculate_mft_target_number()
    except Exception:
        frs_entry = None
    oat_ref = None
    oat_name = None
    try:
        pair = record.calculate_mft_target_reference_and_name()
        if pair:
            oat_ref, oat_name = pair
    except Exception:
        pass
    return LogicalLogRecord(
        lsn=int(record.lsn),
        redo_operation=str(redo_name),
        undo_operation=str(undo_name) if undo_name else None,
        redo_data=record.get_redo_data() or b"",
        undo_data=record.get_undo_data() or b"",
        transaction_id=getattr(record, "transaction_id", None),
        target_vcn=record.get_target_vcn(),
        record_offset=record.get_record_offset(),
        attribute_offset=record.get_attribute_offset(),
        frs_entry=int(frs_entry) if frs_entry is not None else None,
        oat_file_reference=int(oat_ref) if oat_ref is not None else None,
        oat_attribute_name=str(oat_name) if oat_name else None,
    )


def parse_logfile(
    input_path: str | Path,
    *,
    mft_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Parse a standalone $LogFile. ``mft_path`` is ignored (join is deferred)."""
    del mft_path  # Explicit: v1 does not open $MFT.
    LogFileParser, NTFSLogRecord, ResolveNTFSOperation = _require_dfir_ntfs()
    path = Path(input_path)
    documents: list[dict[str, Any]] = []
    with path.open("rb") as handle:
        parser = LogFileParser(handle)
        for client_data in parser.parse_ntfs_records():
            try:
                if not isinstance(client_data, NTFSLogRecord):
                    continue
                logical = logical_from_ntfs_log_record(client_data, ResolveNTFSOperation)
                documents.extend(records_from_logical(logical))
            except Exception as exc:
                lsn = getattr(client_data, "lsn", None)
                logger.warning("Skipping $LogFile LSN %s: %s", lsn, exc)
                continue
    return documents


def write_ocsf_jsonl(input_path: str | Path, output_path: str | Path) -> int:
    """Parse ``input_path`` and write OCSF JSONL to ``output_path``."""
    records = parse_logfile(input_path)
    out = Path(output_path)
    with out.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False))
            handle.write("\n")
    return len(records)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse NTFS $LogFile to OCSF JSONL")
    parser.add_argument(
        "--ocsf",
        action="store_true",
        help="Write OCSF 1.7.0 File System Activity (1001) JSONL",
    )
    parser.add_argument("-f", "--file", required=True, help="Path to $LogFile")
    parser.add_argument("-o", "--outfile", required=True, help="Output JSONL path")
    args = parser.parse_args(argv)
    if not args.ocsf:
        parser.error("logfile.py currently supports --ocsf output only")
    count = write_ocsf_jsonl(args.file, args.outfile)
    logger.info("Wrote %s $LogFile OCSF records", count)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
