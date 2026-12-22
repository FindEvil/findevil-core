#!/usr/bin/env python3
"""
Windows Jump List parsers → OCSF File System Activity (Open).

- Custom destinations (``*.customDestinations-ms``): header + categories + LNKs.
- Automatic destinations (``*.automaticDestinations-ms``): OLE CFB via ``olefile``,
  DestList v1/v2/v3/v4, joined to embedded LNK streams through ``parse_lnk_bytes``.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import math
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Optional

from ..lnk_files.lnk import (
    HAS_ARGUMENTS,
    HAS_ICON_LOCATION,
    HAS_LINK_INFO,
    HAS_LINK_TARGET_ID_LIST,
    HAS_NAME,
    HAS_RELATIVE_PATH,
    HAS_WORKING_DIR,
    IS_UNICODE,
    SHELL_LINK_CLSID,
    SHELL_LINK_HEADER_SIZE,
    LnkParseError,
    extract_username_from_path,
    filetime_to_unix_ms,
    parse_link_info,
    parse_lnk_bytes,
)
from .app_ids import lookup_app_name

try:
    import olefile
except ImportError:  # pragma: no cover - pinned in requirements.txt
    olefile = None  # type: ignore

logger = logging.getLogger(__name__)

# Custom destinations footer (little-endian 0xBABFFBAB).
CUSTOM_FOOTER = 0xBABFFBAB
CUSTOM_FOOTER_BYTES = struct.pack("<I", CUSTOM_FOOTER)

# DestList (automatic destinations) — libyal Jump lists format.
DESTLIST_HEADER_SIZE = 32
DESTLIST_ENTRY_FIXED_V1 = 114  # bytes before UTF-16 path
DESTLIST_ENTRY_FIXED_V3 = 130  # bytes before UTF-16 path (v2+)
DESTLIST_PIN_UNPINNED = -1
# libyal: v1 = Win7; v2+ (incl. v2/v3/v4) share the extended entry layout.
DESTLIST_SUPPORTED_VERSIONS = frozenset({1, 2, 3, 4})

# Bound hostile/malformed CFB streams so a worker cannot OOM on one file.
MAX_OLE_STREAM_BYTES = 16 * 1024 * 1024
MAX_OLE_STREAMS = 4096

# Minimal OLE CFB builder constants (synthetic fixtures only).
_CFB_SECTOR = 512
_CFB_MINI = 64
_CFB_CUTOFF = 4096
_CFB_FREE = 0xFFFFFFFF
_CFB_EOC = 0xFFFFFFFE
_CFB_FATSECT = 0xFFFFFFFD
_CFB_NOSTREAM = 0xFFFFFFFF

# Shell object CLSID for an embedded LNK entry (same GUID as Shell Link CLSID).
LNK_ENTRY_CLSID = SHELL_LINK_CLSID

CATEGORY_CUSTOM = 0
CATEGORY_KNOWN = 1
CATEGORY_TASKS = 2

KNOWN_CATEGORY_NAMES = {
    1: "Frequent",
    2: "Recent",
}

APP_ID_RE = re.compile(r"(?i)^([0-9a-f]{16})\.customDestinations-ms$")


class JumpListParseError(Exception):
    """Fatal Jump List parse error (wrong container / unreadable header)."""


def extract_app_id(source_path: str) -> Optional[str]:
    """AppID is the 16-hex-digit basename prefix of a Jump List file."""
    if not source_path:
        return None
    base = os.path.basename(source_path.replace("\\", "/"))
    match = APP_ID_RE.match(base)
    if match:
        return match.group(1).lower()
    # Collector renames / path noise: take leading hex run before the extension.
    stem = base
    lower = stem.lower()
    for suffix in (".customdestinations-ms", ".automaticdestinations-ms"):
        if lower.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    hex_prefix = re.match(r"(?i)^([0-9a-f]{8,16})", stem)
    if hex_prefix:
        return hex_prefix.group(1).lower()
    return None


def measure_lnk_blob(buf: bytes, offset: int = 0) -> int:
    """Return byte length of one MS-SHLLINK structure starting at ``offset``.

    Walks header → IDList → LinkInfo → StringData → ExtraData (through the
    4-byte TerminalBlock with size 0). Raises ``LnkParseError`` when the
    structure is truncated or invalid.
    """
    if offset + SHELL_LINK_HEADER_SIZE > len(buf):
        raise LnkParseError("File too small for Shell Link header")

    (header_size,) = struct.unpack_from("<I", buf, offset)
    if header_size != SHELL_LINK_HEADER_SIZE:
        raise LnkParseError(f"Invalid ShellLinkHeaderSize: 0x{header_size:X}")
    clsid = buf[offset + 4 : offset + 20]
    if clsid != SHELL_LINK_CLSID:
        raise LnkParseError("Invalid Shell Link CLSID")

    (link_flags,) = struct.unpack_from("<I", buf, offset + 20)
    is_unicode = bool(link_flags & IS_UNICODE)
    pos = offset + SHELL_LINK_HEADER_SIZE

    if link_flags & HAS_LINK_TARGET_ID_LIST:
        if pos + 2 > len(buf):
            raise LnkParseError("idlist_size_truncated")
        (idlist_size,) = struct.unpack_from("<H", buf, pos)
        pos += 2
        if pos + idlist_size > len(buf):
            raise LnkParseError("idlist_truncated")
        pos += idlist_size

    if link_flags & HAS_LINK_INFO:
        if pos + 4 > len(buf):
            raise LnkParseError("link_info_truncated")
        warnings: list[str] = []
        _info, pos = parse_link_info(buf, pos, warnings)
        if any("truncated" in w for w in warnings):
            raise LnkParseError("link_info_truncated")

    string_flags = (
        (HAS_NAME, "name"),
        (HAS_RELATIVE_PATH, "relative_path"),
        (HAS_WORKING_DIR, "working_directory"),
        (HAS_ARGUMENTS, "arguments"),
        (HAS_ICON_LOCATION, "icon_location"),
    )
    for flag_bit, _key in string_flags:
        if not (link_flags & flag_bit):
            continue
        if pos + 2 > len(buf):
            raise LnkParseError("string_data_truncated")
        (count,) = struct.unpack_from("<H", buf, pos)
        pos += 2
        nbytes = count * (2 if is_unicode else 1)
        if pos + nbytes > len(buf):
            raise LnkParseError("string_data_truncated")
        pos += nbytes

    # ExtraData blocks until TerminalBlock (BlockSize == 0).
    while pos + 4 <= len(buf):
        (block_size,) = struct.unpack_from("<I", buf, pos)
        if block_size == 0:
            pos += 4
            break
        if block_size < 8:
            raise LnkParseError("extra_data_invalid_size")
        if pos + block_size > len(buf):
            raise LnkParseError("extra_data_truncated")
        pos += block_size
    else:
        # No terminal block; treat remaining bytes through EOF as the LNK when
        # this is a standalone blob. Callers embedding LNKs must include a
        # TerminalBlock so the next CLSID/footer is not consumed.
        if pos == offset + SHELL_LINK_HEADER_SIZE and pos == len(buf):
            return len(buf) - offset
        if pos < len(buf) and pos == offset:
            raise LnkParseError("empty_lnk")
        # Header-only (or fully walked) without terminal — accept through pos.
        pass

    return pos - offset


def _read_utf16_name(buf: bytes, offset: int, char_count: int) -> tuple[str, int]:
    nbytes = char_count * 2
    if offset + nbytes > len(buf):
        raise JumpListParseError("category_name_truncated")
    name = buf[offset : offset + nbytes].decode("utf-16-le", errors="replace")
    return name, offset + nbytes


def _category_label(
    category_type: int,
    *,
    custom_name: Optional[str] = None,
    known_id: Optional[int] = None,
) -> str:
    if category_type == CATEGORY_CUSTOM:
        return custom_name or "Custom"
    if category_type == CATEGORY_KNOWN:
        if known_id is not None and known_id in KNOWN_CATEGORY_NAMES:
            return KNOWN_CATEGORY_NAMES[known_id]
        return f"Known({known_id})" if known_id is not None else "Known"
    if category_type == CATEGORY_TASKS:
        return "Tasks"
    return f"Category({category_type})"


def _pinned_for_category(category_type: int) -> Optional[bool]:
    """Tasks category counts as pinned; otherwise leave null (spec)."""
    if category_type == CATEGORY_TASKS:
        return True
    return None


def _parse_shell_object_entries(
    buf: bytes,
    offset: int,
    entry_count: int,
    *,
    source_path: str,
    app_id: Optional[str],
    category: str,
    category_type: int,
    entry_base: int,
    warnings: list[str],
) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    pos = offset
    for i in range(entry_count):
        if pos + 16 > len(buf):
            warnings.append(f"shell_object_truncated_entry_{entry_base + i}")
            break
        clsid = buf[pos : pos + 16]
        pos += 16
        if clsid != LNK_ENTRY_CLSID:
            warnings.append(f"unsupported_shell_object_clsid_entry_{entry_base + i}")
            # Best-effort: stop this category rather than guessing length.
            break
        try:
            lnk_len = measure_lnk_blob(buf, pos)
        except LnkParseError as exc:
            warnings.append(f"lnk_measure_failed_entry_{entry_base + i}:{exc}")
            break
        lnk_bytes = buf[pos : pos + lnk_len]
        pos += lnk_len
        try:
            lnk_record = parse_lnk_bytes(lnk_bytes, source_path=source_path)
        except LnkParseError as exc:
            warnings.append(f"lnk_parse_failed_entry_{entry_base + i}:{exc}")
            continue

        record = _decorate_jumplist_record(
            lnk_record,
            app_id=app_id,
            jumplist_type="custom",
            category=category,
            category_type=category_type,
            entry_number=entry_base + i,
            pinned=_pinned_for_category(category_type),
            source_path=source_path,
        )
        records.append(record)
    return records, pos


def _decorate_jumplist_record(
    lnk_record: dict[str, Any],
    *,
    app_id: Optional[str],
    jumplist_type: str,
    category: Optional[str],
    category_type: Optional[int],
    entry_number: int,
    pinned: Optional[bool],
    source_path: str,
    access_count: Optional[int] = None,
    hostname: Optional[str] = None,
    droid_volume_id: Optional[str] = None,
    droid_file_id: Optional[str] = None,
    birth_droid_volume_id: Optional[str] = None,
    birth_droid_file_id: Optional[str] = None,
    destlist_path: Optional[str] = None,
    destlist_time_ms: Optional[int] = None,
    parse_warnings: Optional[list[str]] = None,
) -> dict[str, Any]:
    record = dict(lnk_record)
    unmapped = dict(record.get("unmapped") or {})
    unmapped["app_id"] = app_id
    unmapped["app_name"] = lookup_app_name(app_id)
    unmapped["jumplist_type"] = jumplist_type
    unmapped["entry_number"] = entry_number
    unmapped["access_count"] = access_count
    if category is not None:
        unmapped["category"] = category
    if category_type is not None:
        unmapped["category_type"] = category_type
    unmapped["pinned"] = pinned
    unmapped["source_path"] = source_path or unmapped.get("source_path") or ""
    if hostname:
        unmapped["destlist_hostname"] = hostname
    if droid_volume_id:
        unmapped["droid_volume_id"] = droid_volume_id
    if droid_file_id:
        unmapped["droid_file_id"] = droid_file_id
    if birth_droid_volume_id:
        unmapped["birth_droid_volume_id"] = birth_droid_volume_id
    if birth_droid_file_id:
        unmapped["birth_droid_file_id"] = birth_droid_file_id
    if destlist_path:
        unmapped["destlist_path"] = destlist_path
        file_obj = dict(record.get("file") or {})
        if not file_obj.get("path"):
            file_obj["path"] = destlist_path.replace("\\", "/")
            file_obj["name"] = (
                os.path.basename(destlist_path.replace("\\", "/"))
                or file_obj.get("name")
                or "unknown"
            )
            if "." in (file_obj.get("name") or "") and file_obj.get("type_id") == 1:
                file_obj["ext"] = file_obj["name"].rsplit(".", 1)[-1].lower()
            record["file"] = file_obj
    if destlist_time_ms is not None:
        record["time"] = destlist_time_ms
        unmapped["timestamp_source"] = "destlist_last_access"
        file_obj = dict(record.get("file") or {})
        file_obj["accessed_time"] = destlist_time_ms
        record["file"] = file_obj
    if parse_warnings:
        existing = list(unmapped.get("parse_warnings") or [])
        for warning in parse_warnings:
            if warning not in existing:
                existing.append(warning)
        unmapped["parse_warnings"] = existing

    # Prefer the Jump List path for actor (Users\<user>\…\Recent\…).
    username = extract_username_from_path(source_path) or (
        ((record.get("actor") or {}).get("user") or {}).get("name")
    )
    if username:
        record["actor"] = {"user": {"name": username}}

    # Product metadata for Jump Lists.
    metadata = dict(record.get("metadata") or {})
    product = dict(metadata.get("product") or {})
    product["name"] = "FindEvil Jump List Parser"
    product["version"] = product.get("version") or "1.0"
    metadata["product"] = product
    metadata.setdefault("version", "1.7.0")
    metadata.setdefault("profiles", ["host"])
    record["metadata"] = metadata
    record["unmapped"] = unmapped
    return record


def _guid_to_str(raw: bytes) -> str:
    """Format 16 little-endian MS GUID bytes as dashed string."""
    if len(raw) != 16:
        return ""
    data1, data2, data3 = struct.unpack_from("<IHH", raw, 0)
    data4 = raw[8:16]
    return (
        f"{data1:08x}-{data2:04x}-{data3:04x}-"
        f"{data4[0]:02x}{data4[1]:02x}-"
        f"{data4[2]:02x}{data4[3]:02x}{data4[4]:02x}"
        f"{data4[5]:02x}{data4[6]:02x}{data4[7]:02x}"
    )


def _guid_from_str(value: str) -> bytes:
    """Encode a dashed GUID string to MS GUID bytes (tests / builders)."""
    hexpart = value.replace("-", "")
    if len(hexpart) != 32:
        raise ValueError(f"invalid guid: {value}")
    data1 = int(hexpart[0:8], 16)
    data2 = int(hexpart[8:12], 16)
    data3 = int(hexpart[12:16], 16)
    data4 = bytes.fromhex(hexpart[16:32])
    return struct.pack("<IHH", data1, data2, data3) + data4


def _read_ascii_hostname(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def _float32_access_count(raw_u32: int) -> Optional[int]:
    """Interpret DestList v1 interaction field as a float count when finite."""
    (as_float,) = struct.unpack("<f", struct.pack("<I", raw_u32))
    if math.isnan(as_float) or math.isinf(as_float):
        return None
    if as_float < 0:
        return None
    return int(as_float)


def entry_stream_name(entry_number: int) -> str:
    """CFB stream name for a DestList entry number (lowercase hex, no 0x)."""
    return format(int(entry_number), "x")


def stable_entry_number_from_stream_name(name: str) -> int:
    """Deterministic 31-bit id for non-hex LNK stream names (not ``hash()``)."""
    digest = hashlib.sha256(name.encode("utf-8")).digest()
    return int.from_bytes(digest[:4], "big") & 0x7FFFFFFF


def _entry_number_for_stream_name(name: str) -> tuple[int, Optional[str]]:
    """Return (entry_number, optional warning) for a CFB LNK stream name."""
    try:
        return int(name, 16), None
    except ValueError:
        return (
            stable_entry_number_from_stream_name(name),
            f"non_hex_lnk_stream_{name}",
        )


def parse_destlist_header(data: bytes) -> dict[str, Any]:
    if len(data) < DESTLIST_HEADER_SIZE:
        raise JumpListParseError("DestList header truncated")
    version, entry_count, pinned_count = struct.unpack_from("<III", data, 0)
    return {
        "version": version,
        "entry_count": entry_count,
        "pinned_count": pinned_count,
        "raw_header": data[:DESTLIST_HEADER_SIZE],
    }


def parse_destlist_entry(
    data: bytes,
    offset: int,
    version: int,
) -> tuple[dict[str, Any], int]:
    """Decode one DestList entry; return (fields, next_offset)."""
    if version == 1:
        fixed = DESTLIST_ENTRY_FIXED_V1
    elif version in (2, 3, 4):
        fixed = DESTLIST_ENTRY_FIXED_V3
    else:
        raise JumpListParseError(f"unsupported_destlist_version_{version}")

    if offset + fixed > len(data):
        raise JumpListParseError("destlist_entry_truncated")

    droid_volume_id = _guid_to_str(data[offset + 8 : offset + 24])
    droid_file_id = _guid_to_str(data[offset + 24 : offset + 40])
    birth_droid_volume_id = _guid_to_str(data[offset + 40 : offset + 56])
    birth_droid_file_id = _guid_to_str(data[offset + 56 : offset + 72])
    hostname = _read_ascii_hostname(data[offset + 72 : offset + 88])
    (entry_number,) = struct.unpack_from("<I", data, offset + 88)
    (interaction_raw,) = struct.unpack_from("<I", data, offset + 96)
    (last_access_ft,) = struct.unpack_from("<Q", data, offset + 100)
    (pin_status,) = struct.unpack_from("<i", data, offset + 108)

    if version == 1:
        (path_chars,) = struct.unpack_from("<H", data, offset + 112)
        path_off = offset + 114
        access_count = _float32_access_count(interaction_raw)
        trailer = 0
    else:
        (access_count_u32,) = struct.unpack_from("<I", data, offset + 116)
        (path_chars,) = struct.unpack_from("<H", data, offset + 128)
        path_off = offset + 130
        access_count = int(access_count_u32)
        trailer = 4

    path_bytes = path_chars * 2
    if path_off + path_bytes + trailer > len(data):
        raise JumpListParseError("destlist_path_truncated")
    path = data[path_off : path_off + path_bytes].decode("utf-16-le", errors="replace")
    next_off = path_off + path_bytes + trailer

    pinned = pin_status != DESTLIST_PIN_UNPINNED
    last_access_ms = filetime_to_unix_ms(last_access_ft)

    return (
        {
            "entry_number": entry_number,
            "hostname": hostname or None,
            "droid_volume_id": droid_volume_id or None,
            "droid_file_id": droid_file_id or None,
            "birth_droid_volume_id": birth_droid_volume_id or None,
            "birth_droid_file_id": birth_droid_file_id or None,
            "access_count": access_count,
            "pinned": pinned,
            "pin_status": pin_status,
            "last_access_filetime": last_access_ft,
            "last_access_ms": last_access_ms,
            "path": path,
            "stream_name": entry_stream_name(entry_number),
        },
        next_off,
    )


def parse_destlist_stream(
    data: bytes,
    *,
    warnings: Optional[list[str]] = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Parse DestList header + entries. Unknown versions return header + []."""
    warn = warnings if warnings is not None else []
    if not data:
        warn.append("destlist_empty")
        return {"version": None, "entry_count": 0, "pinned_count": 0}, []

    header = parse_destlist_header(data)
    version = header["version"]
    if version not in DESTLIST_SUPPORTED_VERSIONS:
        warn.append(f"unknown_destlist_version_{version}")
        return header, []

    entries: list[dict[str, Any]] = []
    pos = DESTLIST_HEADER_SIZE
    # Prefer walking until EOF over trusting entry_count (truncated files).
    expected = header["entry_count"]
    while pos < len(data):
        # Stop if remaining bytes are too small for a fixed header.
        min_fixed = DESTLIST_ENTRY_FIXED_V1 if version == 1 else DESTLIST_ENTRY_FIXED_V3
        if pos + min_fixed > len(data):
            if pos < len(data):
                warn.append("destlist_trailing_truncated")
            break
        try:
            entry, pos = parse_destlist_entry(data, pos, version)
        except JumpListParseError as exc:
            warn.append(f"destlist_entry_parse_failed:{exc}")
            break
        entries.append(entry)
        if expected and len(entries) >= expected:
            break

    if expected and len(entries) != expected:
        warn.append(f"destlist_entry_count_mismatch_header_{expected}_parsed_{len(entries)}")
    return header, entries


def build_destlist_entry_bytes(
    *,
    version: int,
    entry_number: int,
    path: str,
    hostname: str = "WS-01",
    last_access_filetime: int = 133_000_000_000_000_000,
    access_count: int = 3,
    pinned: bool = False,
    droid_volume_id: str = "11111111-2222-3333-4455-66778899aabb",
    droid_file_id: str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    birth_droid_volume_id: str = "11111111-2222-3333-4455-66778899aabb",
    birth_droid_file_id: str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
) -> bytes:
    """Hand-built DestList entry bytes for unit tests."""
    out = bytearray(8)  # unknown / checksum
    out += _guid_from_str(droid_volume_id)
    out += _guid_from_str(droid_file_id)
    out += _guid_from_str(birth_droid_volume_id)
    out += _guid_from_str(birth_droid_file_id)
    host = hostname.encode("ascii")[:16]
    out += host + b"\x00" * (16 - len(host))
    out += struct.pack("<I", entry_number)
    out += struct.pack("<I", 0)  # reserved
    if version == 1:
        out += struct.pack("<f", float(access_count))
    else:
        out += struct.pack("<I", 0)  # interaction placeholder
    out += struct.pack("<Q", last_access_filetime)
    out += struct.pack("<i", 0 if pinned else DESTLIST_PIN_UNPINNED)
    path_encoded = path.encode("utf-16-le")
    path_chars = len(path_encoded) // 2
    if version == 1:
        out += struct.pack("<H", path_chars)
        out += path_encoded
    else:
        out += struct.pack("<I", 0)  # unknown status
        out += struct.pack("<I", int(access_count))
        out += struct.pack("<Q", 0)  # unknown
        out += struct.pack("<H", path_chars)
        out += path_encoded
        out += struct.pack("<I", 0)  # trailer / padding
    return bytes(out)


def build_destlist_stream(
    entries: list[bytes],
    *,
    version: int = 3,
    pinned_count: Optional[int] = None,
) -> bytes:
    header = bytearray(DESTLIST_HEADER_SIZE)
    struct.pack_into("<I", header, 0, version)
    struct.pack_into("<I", header, 4, len(entries))
    if pinned_count is None:
        pinned_count = 0
    struct.pack_into("<I", header, 8, pinned_count)
    return bytes(header) + b"".join(entries)


def _cfb_pad(data: bytes, size: int) -> bytes:
    if len(data) == 0:
        return b"\x00" * size
    if len(data) % size == 0:
        return data
    return data + b"\x00" * (size - (len(data) % size))


def build_ole_cfb(streams: dict[str, bytes]) -> bytes:
    """Build a minimal OLE compound file for synthetic automatic destinations."""
    if not streams:
        raise ValueError("CFB requires at least one stream")

    mini_data = bytearray()
    mini_fat: list[int] = []
    stream_start: dict[str, int] = {}
    stream_size: dict[str, int] = {}

    for name, payload in streams.items():
        stream_size[name] = len(payload)
        start = len(mini_data) // _CFB_MINI
        stream_start[name] = start
        padded = _cfb_pad(payload if payload else b"\x00", _CFB_MINI)
        n = len(padded) // _CFB_MINI
        for i in range(n):
            sect = start + i
            nxt = start + i + 1 if i + 1 < n else _CFB_EOC
            while len(mini_fat) <= sect:
                mini_fat.append(_CFB_FREE)
            mini_fat[sect] = nxt
        mini_data += padded

    mini_stream = bytes(mini_data)
    if not mini_fat:
        mini_fat = [_CFB_FREE] * (_CFB_SECTOR // 4)
    mini_fat_bytes = _cfb_pad(b"".join(struct.pack("<I", x) for x in mini_fat), _CFB_SECTOR)

    names = list(streams.keys())

    def dir_entry(
        name: str,
        obj_type: int,
        color: int,
        left: int,
        right: int,
        child: int,
        start: int,
        size: int,
    ) -> bytes:
        name_u16 = (name + "\x00").encode("utf-16-le") if name else b"\x00\x00"
        name_len = len(name_u16)
        name_u16 = name_u16 + b"\x00" * (64 - name_len)
        return (
            name_u16
            + struct.pack("<H", name_len)
            + struct.pack("<BB", obj_type, color)
            + struct.pack("<III", left, right, child)
            + b"\x00" * 16
            + struct.pack("<I", 0)
            + b"\x00" * 16
            + struct.pack("<I", start)
            + struct.pack("<Q", size)
        )

    entries: list[Optional[bytes]] = [None]
    root_child = 1 if names else _CFB_NOSTREAM
    for i, name in enumerate(names):
        right = (i + 2) if i + 1 < len(names) else _CFB_NOSTREAM
        entries.append(
            dir_entry(
                name,
                2,
                1,
                _CFB_NOSTREAM,
                right,
                _CFB_NOSTREAM,
                stream_start[name],
                stream_size[name],
            )
        )
    while len(entries) % 4 != 0:
        entries.append(dir_entry("", 0, 0, _CFB_NOSTREAM, _CFB_NOSTREAM, _CFB_NOSTREAM, 0, 0))

    mini_stream_padded = _cfb_pad(mini_stream, _CFB_SECTOR)
    n_mini_data_sects = len(mini_stream_padded) // _CFB_SECTOR
    n_minifat_sects = len(mini_fat_bytes) // _CFB_SECTOR
    n_dir_sects = len(entries) // 4

    n_fat = 1
    while True:
        total_sects = n_fat + n_dir_sects + n_minifat_sects + n_mini_data_sects
        needed_fat = (total_sects + 127) // 128
        if needed_fat <= n_fat:
            break
        n_fat = needed_fat

    fat = [_CFB_FREE] * (n_fat * 128)
    for i in range(n_fat):
        fat[i] = _CFB_FATSECT

    sect = n_fat
    dir_start = sect
    for i in range(n_dir_sects):
        fat[sect] = sect + 1 if i + 1 < n_dir_sects else _CFB_EOC
        sect += 1
    minifat_start = sect
    for i in range(n_minifat_sects):
        fat[sect] = sect + 1 if i + 1 < n_minifat_sects else _CFB_EOC
        sect += 1
    ministream_start = sect
    for i in range(n_mini_data_sects):
        fat[sect] = sect + 1 if i + 1 < n_mini_data_sects else _CFB_EOC
        sect += 1

    entries[0] = dir_entry(
        "Root Entry",
        5,
        1,
        _CFB_NOSTREAM,
        _CFB_NOSTREAM,
        root_child,
        ministream_start,
        len(mini_stream),
    )
    dir_payload = b"".join(e for e in entries if e is not None)

    header = bytearray(_CFB_SECTOR)
    header[0:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<H", header, 0x18, 0x003E)
    struct.pack_into("<H", header, 0x1A, 0x0003)
    struct.pack_into("<H", header, 0x1C, 0xFFFE)
    struct.pack_into("<H", header, 0x1E, 9)
    struct.pack_into("<H", header, 0x20, 6)
    struct.pack_into("<I", header, 0x2C, n_fat)
    struct.pack_into("<I", header, 0x30, dir_start)
    struct.pack_into("<I", header, 0x38, _CFB_CUTOFF)
    struct.pack_into("<I", header, 0x3C, minifat_start)
    struct.pack_into("<I", header, 0x40, n_minifat_sects)
    struct.pack_into("<I", header, 0x44, _CFB_FREE)
    struct.pack_into("<I", header, 0x48, 0)
    for i in range(109):
        struct.pack_into("<I", header, 0x4C + i * 4, i if i < n_fat else _CFB_FREE)

    fat_bytes = b"".join(struct.pack("<I", x) for x in fat)
    return bytes(header) + fat_bytes + dir_payload + mini_fat_bytes + mini_stream_padded


def build_automatic_destinations_bytes(
    *,
    destlist: bytes,
    lnk_streams: dict[str, bytes],
) -> bytes:
    """Assemble a synthetic ``*.automaticDestinations-ms`` OLE CFB."""
    streams = {"DestList": destlist, **lnk_streams}
    return build_ole_cfb(streams)


def _empty_jumplist_lnk_stub(source_path: str) -> dict[str, Any]:
    """Minimal OCSF shell when a DestList entry has no embedded LNK stream."""
    return {
        "class_uid": 1001,
        "type_uid": 100114,
        "activity_id": 14,
        "category_uid": 1,
        "severity_id": 1,
        "time": None,
        "device": {"name": "unknown", "type_id": 0},
        "file": {"name": "unknown", "path": "", "type_id": 0, "size": 0},
        "unmapped": {"source_path": source_path, "content_sha256": ""},
        "metadata": {
            "version": "1.7.0",
            "product": {"name": "FindEvil Jump List Parser", "version": "1.0"},
            "profiles": ["host"],
        },
    }


def _list_ole_stream_names(ole: Any) -> list[str]:
    names: list[str] = []
    for entry in ole.listdir(streams=True):
        if not entry:
            continue
        # listdir returns path lists; Jump Lists are flat.
        names.append(entry[-1] if isinstance(entry, list) else str(entry))
    return names


def parse_automatic_destinations_bytes(
    data: bytes,
    source_path: str = "",
) -> list[dict[str, Any]]:
    """Parse an automatic destinations OLE CFB into one record per DestList entry.

    Orphan DestList rows (no LNK stream) and orphan LNK streams (no DestList
    row) are still emitted with a warning. Unknown DestList versions warn and
    emit LNK-only records.
    """
    warnings: list[str] = []
    if olefile is None:
        raise JumpListParseError("olefile is not installed")
    if len(data) < 8 or not data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        raise JumpListParseError("Not an OLE compound file")

    try:
        ole = olefile.OleFileIO(data)
    except Exception as exc:
        raise JumpListParseError(f"olefile open failed: {exc}") from exc

    try:
        stream_map: dict[str, bytes] = {}
        stream_names = _list_ole_stream_names(ole)
        if len(stream_names) > MAX_OLE_STREAMS:
            warnings.append(f"ole_stream_count_capped_{len(stream_names)}_limit_{MAX_OLE_STREAMS}")
            stream_names = stream_names[:MAX_OLE_STREAMS]
        for name in stream_names:
            try:
                try:
                    declared = int(ole.get_size([name]))
                except Exception:
                    declared = -1
                if declared > MAX_OLE_STREAM_BYTES:
                    warnings.append(f"ole_stream_skipped_oversized_{name}_size_{declared}")
                    continue
                handle = ole.openstream([name])
                blob = handle.read(MAX_OLE_STREAM_BYTES + 1)
                if len(blob) > MAX_OLE_STREAM_BYTES:
                    warnings.append(f"ole_stream_skipped_oversized_{name}_size_{len(blob)}")
                    continue
                stream_map[name] = blob
            except Exception as exc:
                warnings.append(f"stream_read_failed_{name}:{exc}")
    finally:
        ole.close()

    destlist_bytes = None
    for key, value in list(stream_map.items()):
        if key.lower() == "destlist":
            destlist_bytes = value
            break

    app_id = extract_app_id(source_path)
    records: list[dict[str, Any]] = []
    matched_streams: set[str] = set()

    header: dict[str, Any] = {"version": None}
    entries: list[dict[str, Any]] = []
    if destlist_bytes is None:
        warnings.append("destlist_stream_missing")
    else:
        header, entries = parse_destlist_stream(destlist_bytes, warnings=warnings)

    version = header.get("version")
    if version is not None and version not in DESTLIST_SUPPORTED_VERSIONS:
        # Emit LNK streams only (orphan path).
        for name, blob in stream_map.items():
            if name.lower() == "destlist":
                continue
            matched_streams.add(name)
            entry_number, name_warn = _entry_number_for_stream_name(name)
            if name_warn:
                warnings.append(name_warn)
            try:
                lnk_record = parse_lnk_bytes(blob, source_path=source_path)
            except LnkParseError as exc:
                warnings.append(f"lnk_parse_failed_stream_{name}:{exc}")
                continue
            records.append(
                _decorate_jumplist_record(
                    lnk_record,
                    app_id=app_id,
                    jumplist_type="automatic",
                    category=None,
                    category_type=None,
                    entry_number=entry_number,
                    pinned=None,
                    source_path=source_path,
                    parse_warnings=[f"orphan_lnk_stream_{name}", *warnings[:4]],
                )
            )
        return _attach_warnings(records, warnings, source_path)

    for entry in entries:
        stream_name = entry["stream_name"]
        # olefile stream names are case-insensitive; match ignoring case.
        blob = None
        actual_name = None
        for name, value in stream_map.items():
            if name.lower() == stream_name.lower():
                blob = value
                actual_name = name
                break

        entry_warnings: list[str] = []
        if blob is None:
            entry_warnings.append(f"orphan_destlist_entry_{entry['entry_number']}")
            lnk_record = _empty_jumplist_lnk_stub(source_path)
        else:
            matched_streams.add(actual_name or stream_name)
            try:
                lnk_record = parse_lnk_bytes(blob, source_path=source_path)
            except LnkParseError as exc:
                entry_warnings.append(f"lnk_parse_failed_entry_{entry['entry_number']}:{exc}")
                lnk_record = _empty_jumplist_lnk_stub(source_path)

        records.append(
            _decorate_jumplist_record(
                lnk_record,
                app_id=app_id,
                jumplist_type="automatic",
                category=None,
                category_type=None,
                entry_number=int(entry["entry_number"]),
                pinned=entry.get("pinned"),
                source_path=source_path,
                access_count=entry.get("access_count"),
                hostname=entry.get("hostname"),
                droid_volume_id=entry.get("droid_volume_id"),
                droid_file_id=entry.get("droid_file_id"),
                birth_droid_volume_id=entry.get("birth_droid_volume_id"),
                birth_droid_file_id=entry.get("birth_droid_file_id"),
                destlist_path=entry.get("path"),
                destlist_time_ms=entry.get("last_access_ms"),
                parse_warnings=entry_warnings,
            )
        )

    for name, blob in stream_map.items():
        if name.lower() == "destlist":
            continue
        if any(name.lower() == m.lower() for m in matched_streams):
            continue
        entry_number, name_warn = _entry_number_for_stream_name(name)
        orphan_warnings = [f"orphan_lnk_stream_{name}"]
        if name_warn:
            orphan_warnings.append(name_warn)
        try:
            lnk_record = parse_lnk_bytes(blob, source_path=source_path)
        except LnkParseError as exc:
            warnings.append(f"orphan_lnk_parse_failed_{name}:{exc}")
            continue
        records.append(
            _decorate_jumplist_record(
                lnk_record,
                app_id=app_id,
                jumplist_type="automatic",
                category=None,
                category_type=None,
                entry_number=entry_number,
                pinned=None,
                source_path=source_path,
                parse_warnings=orphan_warnings,
            )
        )

    return _attach_warnings(records, warnings, source_path)


def _attach_warnings(
    records: list[dict[str, Any]],
    warnings: list[str],
    source_path: str,
) -> list[dict[str, Any]]:
    if warnings and records:
        for record in records:
            um = record.setdefault("unmapped", {})
            existing = list(um.get("parse_warnings") or [])
            for warning in warnings:
                if warning not in existing:
                    existing.append(warning)
            um["parse_warnings"] = existing
    elif warnings and not records:
        logger.warning(
            "automatic destinations %s: no records (%s)",
            source_path or "<bytes>",
            "; ".join(warnings[:8]),
        )
    return records


def parse_automatic_destinations_file(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise JumpListParseError(f"Cannot read file: {exc}") from exc
    try:
        return parse_automatic_destinations_bytes(data, source_path=str(path))
    except JumpListParseError:
        raise
    except Exception as exc:
        logger.warning("automatic destinations parse failed for %s: %s", path, exc)
        return []


def parse_custom_destinations_bytes(
    data: bytes,
    source_path: str = "",
) -> list[dict[str, Any]]:
    """Parse a ``*.customDestinations-ms`` blob into one OCSF record per LNK.

    Truncated or malformed sections warn and return whatever was recovered;
    they never raise for mid-file damage. An empty/too-small header raises
    ``JumpListParseError``.
    """
    warnings: list[str] = []
    if len(data) < 12:
        raise JumpListParseError("File too small for custom destinations header")

    (version, category_count, _unknown) = struct.unpack_from("<III", data, 0)
    if version != 2:
        warnings.append(f"unexpected_custom_destinations_version_{version}")

    app_id = extract_app_id(source_path)
    records: list[dict[str, Any]] = []
    pos = 12
    entry_base = 0

    for cat_index in range(category_count):
        if pos + 4 > len(data):
            warnings.append(f"category_header_truncated_{cat_index}")
            break
        (category_type,) = struct.unpack_from("<I", data, pos)
        pos += 4

        custom_name: Optional[str] = None
        known_id: Optional[int] = None
        entry_count = 0

        try:
            if category_type == CATEGORY_CUSTOM:
                if pos + 2 > len(data):
                    raise JumpListParseError("category_name_length_truncated")
                (name_chars,) = struct.unpack_from("<H", data, pos)
                pos += 2
                custom_name, pos = _read_utf16_name(data, pos, name_chars)
                if pos + 4 > len(data):
                    raise JumpListParseError("category_entry_count_truncated")
                (entry_count,) = struct.unpack_from("<I", data, pos)
                pos += 4
            elif category_type == CATEGORY_KNOWN:
                if pos + 4 > len(data):
                    raise JumpListParseError("known_category_id_truncated")
                (known_id,) = struct.unpack_from("<I", data, pos)
                pos += 4
                entry_count = 0
            elif category_type == CATEGORY_TASKS:
                if pos + 4 > len(data):
                    raise JumpListParseError("tasks_entry_count_truncated")
                (entry_count,) = struct.unpack_from("<I", data, pos)
                pos += 4
            else:
                warnings.append(f"unknown_category_type_{category_type}_at_{cat_index}")
                # Try to resync on the next footer.
                footer_at = data.find(CUSTOM_FOOTER_BYTES, pos)
                if footer_at < 0:
                    break
                pos = footer_at + 4
                continue
        except JumpListParseError as exc:
            warnings.append(f"category_parse_failed_{cat_index}:{exc}")
            break

        category = _category_label(category_type, custom_name=custom_name, known_id=known_id)

        if entry_count:
            cat_records, pos = _parse_shell_object_entries(
                data,
                pos,
                entry_count,
                source_path=source_path,
                app_id=app_id,
                category=category,
                category_type=category_type,
                entry_base=entry_base,
                warnings=warnings,
            )
            records.extend(cat_records)
            entry_base += entry_count

        if pos + 4 > len(data):
            warnings.append(f"category_footer_truncated_{cat_index}")
            break
        (footer,) = struct.unpack_from("<I", data, pos)
        if footer != CUSTOM_FOOTER:
            warnings.append(f"category_footer_mismatch_{cat_index}")
            # Attempt resync.
            footer_at = data.find(CUSTOM_FOOTER_BYTES, pos)
            if footer_at < 0:
                break
            pos = footer_at + 4
        else:
            pos += 4

    if warnings and records:
        for record in records:
            um = record.setdefault("unmapped", {})
            existing = list(um.get("parse_warnings") or [])
            for w in warnings:
                if w not in existing:
                    existing.append(w)
            um["parse_warnings"] = existing
    elif warnings and not records:
        # Surface a single empty-success path with warnings via logger; callers
        # still get an empty list rather than a crash.
        logger.warning(
            "custom destinations %s: no records (%s)",
            source_path or "<bytes>",
            "; ".join(warnings[:8]),
        )

    return records


def parse_custom_destinations_file(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise JumpListParseError(f"Cannot read file: {exc}") from exc
    try:
        return parse_custom_destinations_bytes(data, source_path=str(path))
    except JumpListParseError:
        raise
    except Exception as exc:
        logger.warning("custom destinations parse failed for %s: %s", path, exc)
        return []


def parse_jumplist_file(path: str | Path) -> list[dict[str, Any]]:
    """Dispatch by filename to the appropriate Jump List container parser."""
    path = Path(path)
    name = path.name.lower()
    if name.endswith(".customdestinations-ms"):
        return parse_custom_destinations_file(path)
    if name.endswith(".automaticdestinations-ms"):
        return parse_automatic_destinations_file(path)
    raise JumpListParseError(f"Unrecognized Jump List filename: {path.name}")


def build_custom_destinations_bytes(
    categories: list[dict[str, Any]],
    *,
    version: int = 2,
) -> bytes:
    """Assemble a synthetic custom destinations file for tests.

    Each category dict::

        {
            "type": 0|1|2,
            "name": str,          # type 0 only
            "known_id": int,      # type 1 only
            "lnk_blobs": [bytes], # type 0 and 2
        }
    """
    out = bytearray()
    out += struct.pack("<III", version, len(categories), 0)
    for cat in categories:
        cat_type = int(cat["type"])
        out += struct.pack("<I", cat_type)
        lnk_blobs: list[bytes] = list(cat.get("lnk_blobs") or [])
        if cat_type == CATEGORY_CUSTOM:
            name = str(cat.get("name") or "Custom")
            encoded = name.encode("utf-16-le")
            out += struct.pack("<H", len(name))
            out += encoded
            out += struct.pack("<I", len(lnk_blobs))
            for blob in lnk_blobs:
                out += LNK_ENTRY_CLSID
                out += blob
        elif cat_type == CATEGORY_KNOWN:
            out += struct.pack("<I", int(cat.get("known_id") or 1))
        elif cat_type == CATEGORY_TASKS:
            out += struct.pack("<I", len(lnk_blobs))
            for blob in lnk_blobs:
                out += LNK_ENTRY_CLSID
                out += blob
        else:
            raise ValueError(f"unsupported category type {cat_type}")
        out += CUSTOM_FOOTER_BYTES
    return bytes(out)


def ensure_lnk_terminal(lnk_bytes: bytes) -> bytes:
    """Pad a routing-golden header and append a TerminalBlock if needed.

    ``lnk_shelllink.bin`` is a truncated header used for signature routing
    (64 bytes). For Jump List embedding it must be a full 0x4C-byte Shell Link
    header plus the 4-byte ExtraData TerminalBlock — otherwise the next
    shell-object CLSID is misread as ExtraData.
    """
    if len(lnk_bytes) < SHELL_LINK_HEADER_SIZE:
        lnk_bytes = lnk_bytes + (b"\x00" * (SHELL_LINK_HEADER_SIZE - len(lnk_bytes)))
    if len(lnk_bytes) == SHELL_LINK_HEADER_SIZE:
        return lnk_bytes + b"\x00\x00\x00\x00"
    try:
        if measure_lnk_blob(lnk_bytes, 0) == len(lnk_bytes):
            return lnk_bytes
    except LnkParseError:
        pass
    if lnk_bytes.endswith(b"\x00\x00\x00\x00"):
        return lnk_bytes
    return lnk_bytes + b"\x00\x00\x00\x00"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Parse Windows Jump List files to OCSF JSONL")
    parser.add_argument("input", help="Path to a Jump List file")
    parser.add_argument(
        "-o",
        "--output",
        choices=("json", "jsonl"),
        default="jsonl",
        help="Output format (default: jsonl)",
    )
    parser.add_argument(
        "--out-file",
        type=str,
        default=None,
        help="Write output to this path instead of stdout",
    )
    args = parser.parse_args(argv)

    try:
        records = parse_jumplist_file(args.input)
    except JumpListParseError as exc:
        sys.stderr.write(f"Jump List parse error: {exc}\n")
        return 1

    import json

    if args.output == "json":
        text = json.dumps(records, ensure_ascii=False, indent=2)
    else:
        text = "\n".join(json.dumps(r, ensure_ascii=False) for r in records)
        if text:
            text += "\n"

    if args.out_file:
        Path(args.out_file).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
