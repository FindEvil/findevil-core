"""
Clean-room AppCompatCache (ShimCache) decoder.

Bytes in → records + counters out. No hive I/O, no indexing.

Layouts implemented from published format documentation only:
- Mandiant, "Leveraging the Application Compatibility Cache in Forensic
  Investigations" (2012)
- libyal winreg-kb, Application compatibility cache notes
  (https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Application-compatibility-cache.html)

Do not copy community parser code.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

# --- Header / signature constants (little-endian values as documented) ---

WIN7_SIGNATURE = 0xBADC0FEE  # bytes: ee 0f dc ba
XP_SIGNATURE = 0xDEADBEEF  # bytes: ef be ad de
VISTA_2003_SIGNATURE = 0xBADC0FFE  # bytes: fe 0f dc ba

WIN7_HEADER_SIZE = 128
WIN8_HEADER_SIZE = 128
WIN10_HEADER_SIZE_V1 = 48
WIN10_HEADER_SIZE_V2 = 52  # Creators Update and later

WIN7_ENTRY_SIZE_X86 = 32
WIN7_ENTRY_SIZE_X64 = 48

# Insertion flags bit indicated as executed by CSRSS (libyal / Mandiant).
INSERT_FLAG_EXECUTED = 0x00000002

ENTRY_MAGIC_WIN80 = b"00ts"
ENTRY_MAGIC_WIN81_OR_10 = b"10ts"

WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

LayoutName = Literal[
    "win7",
    "win7_x86",
    "win7_x64",
    "win8",
    "win80",
    "win81",
    "win10",
]


@dataclass(frozen=True)
class ShimCacheEntry:
    """One AppCompatCache entry in cache order (position 0 = most recent)."""

    position: int
    path: str
    last_modified: Optional[datetime]  # UTC; None when FILETIME is zero
    executed: Optional[bool]  # None when the layout has no insert flag (Win10+)
    layout: LayoutName


@dataclass
class ShimCacheCounters:
    entries_decoded: int = 0
    unsupported_layout: int = 0
    truncated_or_corrupt: int = 0


@dataclass
class ShimCacheResult:
    entries: list[ShimCacheEntry] = field(default_factory=list)
    layout: Optional[LayoutName] = None
    counters: ShimCacheCounters = field(default_factory=ShimCacheCounters)


def decode_appcompat_cache(value: bytes | bytearray | memoryview | None) -> ShimCacheResult:
    """
    Decode a raw AppCompatCache registry value.

    Never raises for corrupt/truncated/unsupported input: counters report the
    problem and any successfully parsed entries before the failure are kept.
    """
    result = ShimCacheResult()
    if value is None:
        result.counters.truncated_or_corrupt += 1
        return result

    data = bytes(value)
    if len(data) == 0:
        result.counters.truncated_or_corrupt += 1
        return result

    if len(data) < 4:
        result.counters.truncated_or_corrupt += 1
        return result

    header_word = struct.unpack_from("<I", data, 0)[0]

    if header_word == WIN7_SIGNATURE:
        return _decode_win7(data, result)
    if header_word == WIN8_HEADER_SIZE:
        return _decode_win8_family(data, result)
    if header_word in (WIN10_HEADER_SIZE_V1, WIN10_HEADER_SIZE_V2):
        return _decode_win10(data, result, header_size=header_word)

    # XP / 2003 / Vista / unknown — counted, never silently dropped.
    if header_word in (XP_SIGNATURE, VISTA_2003_SIGNATURE):
        result.counters.unsupported_layout += 1
        return result

    result.counters.unsupported_layout += 1
    return result


def _filetime_to_utc(filetime: int) -> Optional[datetime]:
    """FILETIME (100ns since 1601-01-01) → UTC datetime, or None if zero/invalid."""
    if not filetime:
        return None
    try:
        if filetime < 0 or filetime > 0x7FFFFFFFFFFFFFFF:
            return None
        # Convert via integer microseconds to avoid float drift on large values.
        microseconds = filetime // 10
        return WINDOWS_EPOCH + timedelta(microseconds=microseconds)
    except (OverflowError, ValueError, OSError):
        return None


def _decode_utf16_path(raw: bytes) -> str:
    """Decode a UTF-16LE path blob as stored (no NUL expected in path_size bytes)."""
    if not raw:
        return ""
    # Drop a trailing NUL if present in the sized blob.
    if len(raw) >= 2 and raw[-2:] == b"\x00\x00":
        raw = raw[:-2]
    return raw.decode("utf-16-le", errors="replace")


def _path_blob_ok(data: bytes, path_size: int, path_offset: int, min_offset: int) -> bool:
    """True when a UTF-16 path size/offset is even, aligned, and inside the value."""
    if path_size <= 0 or path_size % 2 != 0:
        return False
    if path_offset < min_offset or path_offset % 2 != 0:
        return False
    return path_offset + path_size <= len(data)


def _score_win7_layout(
    data: bytes, entry_count: int, *, arch: LayoutName
) -> Optional[tuple[int, int]]:
    """
    Score how well ``arch`` fits the value.

    Returns ``(valid_entries, last_path_end)`` or ``None`` when the entry array
    itself does not fit. Path offsets must land after the full entry array so a
    crafted x86 FILETIME that merely sits inside the blob cannot impersonate an
    x64 QWORD path offset.
    """
    is_x64 = arch == "win7_x64"
    entry_size = WIN7_ENTRY_SIZE_X64 if is_x64 else WIN7_ENTRY_SIZE_X86
    array_end = WIN7_HEADER_SIZE + entry_count * entry_size
    if array_end > len(data):
        return None

    valid = 0
    last_path_end = array_end
    sample = min(entry_count, 8)
    for index in range(sample):
        offset = WIN7_HEADER_SIZE + index * entry_size
        if offset + entry_size > len(data):
            break
        path_size = struct.unpack_from("<H", data, offset)[0]
        max_path = struct.unpack_from("<H", data, offset + 2)[0]
        if is_x64:
            padding = struct.unpack_from("<I", data, offset + 4)[0]
            path_offset = struct.unpack_from("<Q", data, offset + 8)[0]
            filetime = struct.unpack_from("<Q", data, offset + 16)[0]
            # Documented padding; a real x86 DWORD path offset is never 0 here.
            if padding != 0:
                continue
            # Offsets in a registry value are 32-bit in practice.
            if path_offset > 0xFFFFFFFF:
                continue
        else:
            path_offset = struct.unpack_from("<I", data, offset + 4)[0]
            filetime = struct.unpack_from("<Q", data, offset + 8)[0]

        if not _path_blob_ok(data, path_size, int(path_offset), array_end):
            continue
        # max_path is path_size or path_size+2 (with the trailing NUL).
        if max_path not in (0, path_size, path_size + 2) and max_path < path_size:
            continue
        # A non-zero FILETIME on the other layout would sit where this layout
        # stores flags / data size; tiny values are a mismatch signal, not a
        # hard reject, because last_modified may legitimately be zero.
        if filetime and filetime < 10**15:
            continue
        valid += 1
        last_path_end = max(last_path_end, int(path_offset) + path_size)
    return valid, last_path_end


def _win7_arch(data: bytes, entry_count: int) -> LayoutName:
    """
    Distinguish Win7 x86 vs x64.

    Checks path offsets, lengths, UTF-16 alignment, and (for x64) padding
    across several entries. A crafted x86 FILETIME that looks like a path
    offset is not enough to pick x64: x64 requires zero padding at +4, and
    path offsets must fall after the full x64 entry array.

    Empty caches cannot be typed by architecture; return ``win7``.
    """
    if entry_count <= 0 or len(data) <= WIN7_HEADER_SIZE:
        return "win7"

    x64_score = _score_win7_layout(data, entry_count, arch="win7_x64")
    x86_score = _score_win7_layout(data, entry_count, arch="win7_x86")

    x64_valid = x64_score[0] if x64_score is not None else -1
    x86_valid = x86_score[0] if x86_score is not None else -1

    if x64_valid > x86_valid and x64_valid > 0:
        return "win7_x64"
    if x86_valid > x64_valid and x86_valid > 0:
        return "win7_x86"
    if x64_valid == x86_valid and x64_valid > 0:
        # Tie: prefer the layout whose last path ends closer to the blob end.
        x64_end = x64_score[1] if x64_score is not None else 0
        x86_end = x86_score[1] if x86_score is not None else 0
        if abs(len(data) - x64_end) < abs(len(data) - x86_end):
            return "win7_x64"
        return "win7_x86"

    # Neither interpretation validated an entry. Prefer x86 when the first
    # record's +4 DWORD is a plausible path offset (x64 padding would be 0).
    if len(data) >= WIN7_HEADER_SIZE + 8:
        first_dword = struct.unpack_from("<I", data, WIN7_HEADER_SIZE + 4)[0]
        if first_dword >= WIN7_HEADER_SIZE:
            return "win7_x86"
    if entry_count > 0 and len(data) >= WIN7_HEADER_SIZE + WIN7_ENTRY_SIZE_X64:
        first_pad = (
            struct.unpack_from("<I", data, WIN7_HEADER_SIZE + 4)[0]
            if len(data) >= WIN7_HEADER_SIZE + 8
            else 0
        )
        if first_pad == 0:
            return "win7_x64"
    return "win7_x86"


def _decode_win7(data: bytes, result: ShimCacheResult) -> ShimCacheResult:
    if len(data) < WIN7_HEADER_SIZE:
        result.counters.truncated_or_corrupt += 1
        return result

    entry_count = struct.unpack_from("<I", data, 4)[0]
    layout = _win7_arch(data, entry_count)
    result.layout = layout
    is_x64 = layout == "win7_x64"
    entry_size = WIN7_ENTRY_SIZE_X64 if is_x64 else WIN7_ENTRY_SIZE_X86

    offset = WIN7_HEADER_SIZE
    for position in range(entry_count):
        if offset + entry_size > len(data):
            result.counters.truncated_or_corrupt += 1
            break

        path_size = struct.unpack_from("<H", data, offset)[0]
        if is_x64:
            path_offset = struct.unpack_from("<Q", data, offset + 8)[0]
            filetime = struct.unpack_from("<Q", data, offset + 16)[0]
            insertion_flags = struct.unpack_from("<I", data, offset + 24)[0]
        else:
            path_offset = struct.unpack_from("<I", data, offset + 4)[0]
            filetime = struct.unpack_from("<Q", data, offset + 8)[0]
            insertion_flags = struct.unpack_from("<I", data, offset + 16)[0]

        if path_size > 0 and (
            path_offset + path_size > len(data) or path_offset < WIN7_HEADER_SIZE
        ):
            result.counters.truncated_or_corrupt += 1
            break

        path = (
            _decode_utf16_path(data[path_offset : path_offset + path_size])
            if path_size
            else ""
        )
        executed = bool(insertion_flags & INSERT_FLAG_EXECUTED)
        result.entries.append(
            ShimCacheEntry(
                position=position,
                path=path,
                last_modified=_filetime_to_utc(filetime),
                executed=executed,
                layout=layout if layout != "win7" else ("win7_x64" if is_x64 else "win7_x86"),
            )
        )
        result.counters.entries_decoded += 1
        offset += entry_size

    # Normalize layout on entries when empty-cache ``win7`` was used.
    if result.entries and result.layout == "win7":
        result.layout = result.entries[0].layout
    return result


def _decode_win8_family(data: bytes, result: ShimCacheResult) -> ShimCacheResult:
    if len(data) < WIN8_HEADER_SIZE:
        result.counters.truncated_or_corrupt += 1
        return result

    # Distinguish 8.0 vs 8.1 from the first entry magic when present.
    layout: LayoutName = "win8"
    if len(data) >= WIN8_HEADER_SIZE + 4:
        magic = data[WIN8_HEADER_SIZE : WIN8_HEADER_SIZE + 4]
        if magic == ENTRY_MAGIC_WIN80:
            layout = "win80"
        elif magic == ENTRY_MAGIC_WIN81_OR_10:
            layout = "win81"

    result.layout = layout
    if layout == "win8":
        # Header only (empty cache) — nothing more to decode.
        return result

    return _decode_ts_entries(
        data,
        result,
        start=WIN8_HEADER_SIZE,
        layout=layout,
        entry_magic=ENTRY_MAGIC_WIN80 if layout == "win80" else ENTRY_MAGIC_WIN81_OR_10,
        has_insert_flags=True,
        win81_extra_u16=(layout == "win81"),
        expected_count=None,
    )


def _decode_win10(
    data: bytes, result: ShimCacheResult, *, header_size: int
) -> ShimCacheResult:
    if len(data) < header_size:
        result.counters.truncated_or_corrupt += 1
        return result

    result.layout = "win10"
    # Entry count lives at different offsets for the two header sizes.
    if header_size == WIN10_HEADER_SIZE_V1:
        entry_count = struct.unpack_from("<I", data, 36)[0]
    else:
        entry_count = struct.unpack_from("<I", data, 40)[0]

    if entry_count == 0:
        return result

    return _decode_ts_entries(
        data,
        result,
        start=header_size,
        layout="win10",
        entry_magic=ENTRY_MAGIC_WIN81_OR_10,
        has_insert_flags=False,
        win81_extra_u16=False,
        expected_count=entry_count,
    )


def _decode_ts_entries(
    data: bytes,
    result: ShimCacheResult,
    *,
    start: int,
    layout: LayoutName,
    entry_magic: bytes,
    has_insert_flags: bool,
    win81_extra_u16: bool,
    expected_count: Optional[int],
) -> ShimCacheResult:
    """
    Decode Win8.0 / Win8.1 / Win10 variable-length entries that begin with a
    4-byte magic (``00ts`` or ``10ts``).
    """
    offset = start
    position = 0
    while True:
        if expected_count is not None and position >= expected_count:
            break
        if offset >= len(data):
            # Ran out of bytes before expected_count → truncated.
            if expected_count is not None and position < expected_count:
                result.counters.truncated_or_corrupt += 1
            break

        # Need at least magic + unknown + entry_data_size + path_size
        if offset + 14 > len(data):
            result.counters.truncated_or_corrupt += 1
            break

        magic = data[offset : offset + 4]
        if magic != entry_magic:
            result.counters.truncated_or_corrupt += 1
            break

        entry_data_size = struct.unpack_from("<I", data, offset + 8)[0]
        # Full entry length = 12-byte prefix + entry_data_size.
        full_size = 12 + entry_data_size
        if offset + full_size > len(data):
            result.counters.truncated_or_corrupt += 1
            break

        path_size = struct.unpack_from("<H", data, offset + 12)[0]
        path_start = offset + 14
        if path_size > entry_data_size or path_start + path_size > offset + full_size:
            result.counters.truncated_or_corrupt += 1
            break

        path = _decode_utf16_path(data[path_start : path_start + path_size])
        cursor = path_start + path_size

        executed: Optional[bool]
        if has_insert_flags:
            if cursor + 8 > offset + full_size:
                result.counters.truncated_or_corrupt += 1
                break
            insertion_flags = struct.unpack_from("<I", data, cursor)[0]
            cursor += 4
            cursor += 4  # shim flags (unused)
            if win81_extra_u16:
                if cursor + 2 > offset + full_size:
                    result.counters.truncated_or_corrupt += 1
                    break
                cursor += 2
            executed = bool(insertion_flags & INSERT_FLAG_EXECUTED)
        else:
            # Win10+: no reliable execution flag in published sources.
            executed = None

        if cursor + 8 > offset + full_size:
            result.counters.truncated_or_corrupt += 1
            break
        filetime = struct.unpack_from("<Q", data, cursor)[0]

        result.entries.append(
            ShimCacheEntry(
                position=position,
                path=path,
                last_modified=_filetime_to_utc(filetime),
                executed=executed,
                layout=layout,
            )
        )
        result.counters.entries_decoded += 1
        position += 1
        offset += full_size

    return result
