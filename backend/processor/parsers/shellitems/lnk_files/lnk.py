#!/usr/bin/env python3
"""
Windows Shell Link (.lnk / MS-SHLLINK) parser → OCSF File System Activity (Open).

One OCSF record per LNK. IDList segments use shared ShellItems.py for MFT refs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

# Shared shell-item codec lives one directory up (shellitems/)
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ShellItems  # noqa: E402

SHELL_LINK_HEADER_SIZE = 0x4C
SHELL_LINK_CLSID = bytes.fromhex("0114020000000000C000000000000046")

# LinkFlags
HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080
HAS_EXP_STRING = 0x00000200
RUN_AS_USER = 0x00002000
HAS_EXP_ICON = 0x00004000

# ExtraData signatures
TRACKER_DATA_BLOCK = 0xA0000003
PROPERTY_STORE_DATA_BLOCK = 0xA0000009

SOURCE_MFT_TOKEN_RE = re.compile(r"__(\d+)-(\d+)__", re.IGNORECASE)

WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


class LnkParseError(Exception):
    """Fatal parse error (wrong signature / unreadable)."""


def filetime_to_unix_ms(filetime: int) -> Optional[int]:
    """Convert Windows FILETIME (100ns since 1601) to Unix ms, or None if invalid."""
    if not filetime or filetime == 0:
        return None
    try:
        # Reject clearly invalid values
        if filetime < 0 or filetime > 0x7FFFFFFFFFFFFFFF:
            return None
        seconds = filetime / 10_000_000
        dt = WINDOWS_EPOCH.timestamp() + seconds
        if dt < 0 or dt > 4102444800:  # ~2100
            return None
        return int(dt * 1000)
    except (OverflowError, OSError, ValueError):
        return None


def datetime_to_unix_ms(dt: datetime) -> Optional[int]:
    if dt is None or dt == datetime.min:
        return None
    try:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except (OverflowError, OSError, ValueError):
        return None


def decode_link_flags(flags: int) -> dict[str, bool]:
    return {
        "has_id_list": bool(flags & HAS_LINK_TARGET_ID_LIST),
        "has_link_info": bool(flags & HAS_LINK_INFO),
        "has_name": bool(flags & HAS_NAME),
        "has_relative_path": bool(flags & HAS_RELATIVE_PATH),
        "has_working_dir": bool(flags & HAS_WORKING_DIR),
        "has_arguments": bool(flags & HAS_ARGUMENTS),
        "has_icon_location": bool(flags & HAS_ICON_LOCATION),
        "is_unicode": bool(flags & IS_UNICODE),
        "has_exp_string": bool(flags & HAS_EXP_STRING),
        "run_as_user": bool(flags & RUN_AS_USER),
        "has_exp_icon": bool(flags & HAS_EXP_ICON),
    }


def format_mft_reference(entry: int, sequence: int) -> str:
    return f"{entry}-{sequence}"


def extract_source_mft_from_path(path: str) -> Optional[dict[str, Any]]:
    """Best-effort FileVault / fe-mft `__entry-seq__` token from filename."""
    if not path:
        return None
    base = os.path.basename(path.replace("\\", "/"))
    match = SOURCE_MFT_TOKEN_RE.search(base)
    if not match:
        return None
    entry = int(match.group(1))
    sequence = int(match.group(2))
    return {
        "source_mft_entry": entry,
        "source_mft_sequence": sequence,
        "source_mft_reference": format_mft_reference(entry, sequence),
    }


def extract_username_from_path(path: str) -> Optional[str]:
    if not path:
        return None
    normalized = path.replace("/", "\\")
    parts = normalized.split("\\")
    for i, part in enumerate(parts):
        if part.lower() == "users" and i + 1 < len(parts):
            user = parts[i + 1]
            if user and user.lower() not in ("public", "default", "default user", "all users"):
                return user
    return None


def _shell_type_for_item(item: Any) -> str:
    class_name = item.__class__.__name__
    mapping = {
        "SHITEM_FILEENTRY": "File",
        "SHITEM_FOLDERENTRY": "Root folder: GUID",
        "SHITEM_VOLUMEENTRY": "Drive letter",
        "SHITEM_NETWORKLOCATIONENTRY": "Network location",
        "SHITEM_CONTROLPANELENTRY": "GUID: Control panel",
        "SHITEM_CONTROLPANELCATEGORY": "Control Panel Category",
        "SHITEM_DELEGATE": "Directory",
        "SHITEM_WITH_EXTENSION": "Directory",
        "SHITEM_URIENTRY": "URI",
        "SHITEM_APPLICATION": "Application",
        "SHITEM_COMPRESSEDFOLDER": "Compressed folder",
        "SHITEM_CDBURN": "CD Burn",
        "SHITEM_USERSPROPERTVIEW": "Variable: Users property view",
    }
    if class_name in mapping:
        return mapping[class_name]
    try:
        name = item.name()
        if name.endswith(":"):
            return "Drive letter"
        if "\\\\" in name:
            return "Network location"
        if hasattr(item, "is_dir") and item.is_dir():
            return "Directory"
        if hasattr(item, "is_file") and item.is_file():
            return "File"
    except Exception:
        pass
    return "Unknown"


def _ocsf_type_id(shell_type: str) -> int:
    if shell_type in ("Directory", "Root folder: GUID", "Control Panel Category"):
        return 2
    if shell_type == "File":
        return 1
    if shell_type in ("Drive letter", "Network location"):
        return 3
    return 0


def _read_string_data(buf: bytes, offset: int, is_unicode: bool) -> tuple[str, int]:
    if offset + 2 > len(buf):
        raise LnkParseError("Truncated StringData length")
    (char_count,) = struct.unpack_from("<H", buf, offset)
    offset += 2
    if char_count == 0:
        return "", offset
    if is_unicode:
        byte_len = char_count * 2
        if offset + byte_len > len(buf):
            raise LnkParseError("Truncated Unicode StringData")
        raw = buf[offset : offset + byte_len]
        text = raw.decode("utf-16-le", errors="replace")
        return text, offset + byte_len
    if offset + char_count > len(buf):
        raise LnkParseError("Truncated ANSI StringData")
    raw = buf[offset : offset + char_count]
    text = raw.decode("cp1252", errors="replace")
    return text, offset + char_count


def _guid_bytes_to_str(b: bytes) -> str:
    if len(b) != 16:
        return ""
    d1, d2, d3 = struct.unpack_from("<IHH", b, 0)
    d4 = b[8:16]
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4[0]:02x}{d4[1]:02x}-{d4[2:].hex()}"


def shell_item_datetime_to_ms(dt: Any) -> Optional[int]:
    """Convert a ShellItems DOS/FILETIME datetime to Unix ms; omit invalid/min values."""
    if dt is None:
        return None
    try:
        if dt == datetime.min or getattr(dt, "year", 0) <= 1601:
            return None
    except Exception:
        return None
    return datetime_to_unix_ms(dt)


def extract_shell_item_times(item: Any) -> dict[str, int]:
    """
    LECmd-style shell-item / extension-block times (DOS dates).
    Returns created_time / modified_time / accessed_time as Unix ms when present.
    """
    out: dict[str, int] = {}
    for method_name, field_name in (
        ("cr_date", "created_time"),
        ("m_date", "modified_time"),
        ("a_date", "accessed_time"),
    ):
        try:
            method = getattr(item, method_name, None)
            if method is None:
                continue
            ms = shell_item_datetime_to_ms(method() if callable(method) else method)
            if ms is not None:
                out[field_name] = ms
        except Exception:
            continue
    return out


def first_shell_item_timestamp_ms(segments: list[dict[str, Any]]) -> Optional[int]:
    """Prefer leaf segment times (access → modify → create), else walk ancestors."""
    for seg in reversed(segments):
        for key in ("accessed_time", "modified_time", "created_time"):
            value = seg.get(key)
            if isinstance(value, int) and value > 0:
                return value
    return None


def parse_idlist_segments(idlist_bytes: bytes, warnings: list[str]) -> list[dict[str, Any]]:
    """Parse LinkTargetIDList payload (without the 2-byte IDListSize prefix)."""
    segments: list[dict[str, Any]] = []
    if not idlist_bytes:
        return segments
    try:
        # SHITEMLIST expects the list starting at offset 0 with size-prefixed items
        shell_list = ShellItems.SHITEMLIST(idlist_bytes, 0, None)
        for index, item in enumerate(shell_list.items()):
            seg: dict[str, Any] = {
                "index": index,
                "shell_type": _shell_type_for_item(item),
            }
            try:
                name = item.name()
                if name and name != "??":
                    seg["name"] = name
            except Exception:
                pass
            try:
                entry = int(item.mft_entry() or 0)
                sequence = int(item.mft_sequence() or 0)
            except Exception:
                entry, sequence = 0, 0
            if entry > 0:
                seg["mft_entry"] = entry
                seg["mft_sequence"] = sequence
                seg["mft_reference"] = format_mft_reference(entry, sequence)
                seg["has_extension_blocks"] = True
            times = extract_shell_item_times(item)
            if times:
                seg.update(times)
                # DOS / Beef0004 times imply an extension block even without MFT
                seg.setdefault("has_extension_blocks", True)
            segments.append(seg)
    except Exception as exc:
        warnings.append(f"idlist_parse_error:{exc.__class__.__name__}")
    return segments


def select_primary_mft(segments: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Leaf with MFT, else nearest ancestor with MFT."""
    for seg in reversed(segments):
        if "mft_reference" in seg:
            return {
                "mft_entry": seg["mft_entry"],
                "mft_sequence": seg["mft_sequence"],
                "mft_reference": seg["mft_reference"],
            }
    return None


def parse_link_info(buf: bytes, offset: int, warnings: list[str]) -> tuple[dict[str, Any], int]:
    """Parse LinkInfo starting at offset; return fields and end offset."""
    out: dict[str, Any] = {}
    if offset + 4 > len(buf):
        warnings.append("link_info_truncated")
        return out, offset
    (link_info_size,) = struct.unpack_from("<I", buf, offset)
    if link_info_size < 0x1C or offset + link_info_size > len(buf):
        warnings.append("link_info_invalid_size")
        return out, offset + max(link_info_size, 0)

    end = offset + link_info_size
    try:
        (
            _size,
            header_size,
            flags,
            volume_id_offset,
            local_base_path_offset,
            _common_network_offset,
            _common_path_suffix_offset,
        ) = struct.unpack_from("<IIIIIII", buf, offset)
    except struct.error:
        warnings.append("link_info_header_error")
        return out, end

    # VolumeID when VolumeIDAndLocalBasePath set (bit 0)
    if flags & 0x1 and volume_id_offset and offset + volume_id_offset + 16 <= end:
        vol_off = offset + volume_id_offset
        try:
            (vol_size, drive_type, drive_serial, vol_label_offset) = struct.unpack_from(
                "<IIII", buf, vol_off
            )
            out["drive_type"] = drive_type
            out["volume_serial"] = f"0x{drive_serial:08X}"
            # ANSI volume label
            if vol_label_offset and vol_off + vol_label_offset < vol_off + vol_size:
                label_off = vol_off + vol_label_offset
                label_end = buf.find(b"\x00", label_off, vol_off + vol_size)
                if label_end < 0:
                    label_end = vol_off + vol_size
                out["volume_label"] = buf[label_off:label_end].decode("cp1252", errors="replace")
        except Exception:
            warnings.append("volume_id_parse_error")

        if local_base_path_offset and offset + local_base_path_offset < end:
            path_off = offset + local_base_path_offset
            # Prefer unicode local base path if present (after header_size >= 0x24)
            unicode_local_off = None
            if header_size >= 0x24 and offset + 28 + 4 <= end:
                try:
                    (unicode_local_off,) = struct.unpack_from("<I", buf, offset + 28)
                except struct.error:
                    unicode_local_off = None
            if unicode_local_off and offset + unicode_local_off < end:
                ude = buf.find(b"\x00\x00", offset + unicode_local_off, end)
                raw = buf[offset + unicode_local_off : ude if ude >= 0 else end]
                if len(raw) % 2:
                    raw = raw[:-1]
                out["local_base_path"] = raw.decode("utf-16-le", errors="replace")
            else:
                zend = buf.find(b"\x00", path_off, end)
                out["local_base_path"] = buf[path_off : zend if zend >= 0 else end].decode(
                    "cp1252", errors="replace"
                )

    # CommonNetworkRelativeLink when bit 1 set
    if flags & 0x2:
        try:
            (_size2, _hs2, _fl2, _vid, _lbp, cnrl_offset, _cps) = struct.unpack_from(
                "<IIIIIII", buf, offset
            )
            if cnrl_offset and offset + cnrl_offset + 20 <= end:
                n_off = offset + cnrl_offset
                (_nsize, _nflags, net_name_offset, device_name_offset, _np) = struct.unpack_from(
                    "<IIIII", buf, n_off
                )
                if net_name_offset:
                    no = n_off + net_name_offset
                    ne = buf.find(b"\x00", no, end)
                    out["network_share_name"] = buf[no : ne if ne >= 0 else end].decode(
                        "cp1252", errors="replace"
                    )
                if device_name_offset:
                    do = n_off + device_name_offset
                    de = buf.find(b"\x00", do, end)
                    out["network_device_name"] = buf[do : de if de >= 0 else end].decode(
                        "cp1252", errors="replace"
                    )
        except Exception:
            warnings.append("network_link_parse_error")

    return out, end


def parse_tracker_block(body: bytes) -> dict[str, Any]:
    """Parse TrackerDataBlock body after size+signature (Length, Version, MachineID, Droids)."""
    out: dict[str, Any] = {}
    if len(body) < 24:
        return out
    try:
        machine_raw = body[8:24]
        machine = machine_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if machine:
            out["tracker_machine_id"] = machine
        if len(body) >= 88:
            out["tracker_droid_volume_id"] = _guid_bytes_to_str(body[24:40])
            out["tracker_droid_file_id"] = _guid_bytes_to_str(body[40:56])
            out["tracker_birth_droid_volume_id"] = _guid_bytes_to_str(body[56:72])
            out["tracker_birth_droid_file_id"] = _guid_bytes_to_str(body[72:88])
    except Exception:
        pass
    return out


def parse_extra_data(buf: bytes, offset: int, warnings: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    signatures: list[str] = []
    pos = offset
    while pos + 8 <= len(buf):
        (block_size, signature) = struct.unpack_from("<II", buf, pos)
        if block_size < 4 or block_size == 0:
            break
        if pos + block_size > len(buf):
            warnings.append("extra_data_truncated")
            break
        body = buf[pos + 8 : pos + block_size]
        signatures.append(f"0x{signature:08X}")
        if signature == TRACKER_DATA_BLOCK:
            out.update(parse_tracker_block(body))
        pos += block_size
    if signatures:
        out["extra_data_block_signatures"] = signatures
    return out


def reconstruct_path(
    segments: list[dict[str, Any]],
    link_info: dict[str, Any],
    relative_path: Optional[str],
    working_dir: Optional[str],
) -> tuple[str, str, int]:
    """Return (file_path_forward_slash, leaf_name, type_id)."""
    if link_info.get("local_base_path"):
        path = str(link_info["local_base_path"]).replace("\\", "/")
        name = os.path.basename(path) or path
        leaf_type = 1
        if segments:
            leaf_type = _ocsf_type_id(segments[-1].get("shell_type", "Unknown"))
        return path, name, leaf_type

    share = link_info.get("network_share_name") or ""
    if share:
        # UNC style
        unc = share.replace("\\", "/")
        if not unc.startswith("//"):
            unc = "//" + unc.lstrip("/")
        name = os.path.basename(unc.rstrip("/")) or unc
        return unc, name, 1

    names = [str(s["name"]) for s in segments if s.get("name")]
    if names:
        # Skip root GUID labels for cleaner path when drive present
        path_parts = []
        for s in segments:
            n = s.get("name")
            if not n:
                continue
            st = s.get("shell_type", "")
            if st == "Root folder: GUID" and n in ("My Computer", "Computers and Devices"):
                continue
            path_parts.append(n.rstrip("\\"))
        path = "/".join(path_parts).replace("\\", "/")
        # Normalize drive "C:" -> "C:/"
        if re.match(r"^[A-Za-z]:$", path_parts[0] if path_parts else ""):
            path = path_parts[0] + "/" + "/".join(path_parts[1:])
        leaf = path_parts[-1] if path_parts else "unknown"
        leaf_type = _ocsf_type_id(segments[-1].get("shell_type", "Unknown")) if segments else 0
        return path.replace("\\", "/"), leaf, leaf_type

    if relative_path and working_dir:
        joined = os.path.normpath(os.path.join(working_dir, relative_path))
        path = joined.replace("\\", "/")
        return path, os.path.basename(path), 1
    if relative_path:
        path = relative_path.replace("\\", "/")
        return path, os.path.basename(path), 1
    return "", "unknown", 0


def choose_timestamp(
    header_access: Optional[int],
    header_write: Optional[int],
    header_create: Optional[int],
    shell_item_ms: Optional[int],
    evidence_mtime_ms: Optional[int],
) -> tuple[int, str]:
    for value, source in (
        (header_access, "header_access"),
        (header_write, "header_write"),
        (header_create, "header_create"),
        (shell_item_ms, "shell_item"),
        (evidence_mtime_ms, "evidence_mtime"),
    ):
        if value and value > 0:
            return value, source
    now_ms = int(datetime.now(tz=timezone.utc).timestamp() * 1000)
    return now_ms, "evidence_mtime"


def parse_lnk_bytes(data: bytes, source_path: str = "") -> dict[str, Any]:
    """Parse LNK bytes into one OCSF-oriented record (no ES envelope)."""
    warnings: list[str] = []
    if len(data) < SHELL_LINK_HEADER_SIZE:
        raise LnkParseError("File too small for Shell Link header")

    (header_size,) = struct.unpack_from("<I", data, 0)
    if header_size != SHELL_LINK_HEADER_SIZE:
        raise LnkParseError(f"Invalid ShellLinkHeaderSize: 0x{header_size:X}")
    clsid = data[4:20]
    if clsid != SHELL_LINK_CLSID:
        raise LnkParseError("Invalid Shell Link CLSID")

    (
        link_flags,
        file_attributes,
        creation_ft,
        access_ft,
        write_ft,
        file_size,
        icon_index,
        show_command,
        hotkey,
        _r1,
        _r2,
        _r3,
    ) = struct.unpack_from("<IIQQQIIIHHII", data, 20)

    flags_decoded = decode_link_flags(link_flags)
    is_unicode = flags_decoded["is_unicode"]

    offset = SHELL_LINK_HEADER_SIZE
    segments: list[dict[str, Any]] = []

    if flags_decoded["has_id_list"]:
        if offset + 2 > len(data):
            warnings.append("idlist_size_truncated")
        else:
            (idlist_size,) = struct.unpack_from("<H", data, offset)
            offset += 2
            if idlist_size == 0:
                warnings.append("empty_idlist")
            elif offset + idlist_size > len(data):
                warnings.append("idlist_truncated")
                # Best-effort: parse what we have
                id_bytes = data[offset:]
                segments = parse_idlist_segments(id_bytes, warnings)
                offset = len(data)
            else:
                id_bytes = data[offset : offset + idlist_size]
                # IDListSize includes the terminal null item; payload is idlist_size bytes
                # SHITEMLIST walks until size==0; pass full IDList bytes
                segments = parse_idlist_segments(id_bytes, warnings)
                offset += idlist_size
    else:
        warnings.append("no_id_list")

    link_info: dict[str, Any] = {}
    if flags_decoded["has_link_info"] and offset < len(data):
        link_info, offset = parse_link_info(data, offset, warnings)

    string_fields: dict[str, str] = {}
    string_flag_map = (
        (HAS_NAME, "description"),
        (HAS_RELATIVE_PATH, "relative_path"),
        (HAS_WORKING_DIR, "working_directory"),
        (HAS_ARGUMENTS, "arguments"),
        (HAS_ICON_LOCATION, "icon_location"),
    )
    for flag_bit, key in string_flag_map:
        if link_flags & flag_bit:
            try:
                text, offset = _read_string_data(data, offset, is_unicode)
                if text:
                    string_fields[key] = text
            except LnkParseError as exc:
                warnings.append(f"string_data_{key}:{exc}")
                break

    extra = {}
    if offset < len(data):
        extra = parse_extra_data(data, offset, warnings)

    primary = select_primary_mft(segments)
    path, name, type_id = reconstruct_path(
        segments,
        link_info,
        string_fields.get("relative_path"),
        string_fields.get("working_directory"),
    )

    # Prefer leaf shell type for type_id when available
    leaf_shell = segments[-1]["shell_type"] if segments else None
    if leaf_shell:
        type_id = _ocsf_type_id(leaf_shell)

    header_create = filetime_to_unix_ms(creation_ft)
    header_access = filetime_to_unix_ms(access_ft)
    header_write = filetime_to_unix_ms(write_ft)

    shell_item_ms = first_shell_item_timestamp_ms(segments)

    evidence_mtime_ms = None
    if source_path and os.path.isfile(source_path):
        try:
            evidence_mtime_ms = int(os.path.getmtime(source_path) * 1000)
        except OSError:
            pass

    time_ms, timestamp_source = choose_timestamp(
        header_access, header_write, header_create, shell_item_ms, evidence_mtime_ms
    )

    unmapped: dict[str, Any] = {
        "link_flags_raw": link_flags,
        "link_flags": flags_decoded,
        "file_attributes_raw": file_attributes,
        "show_command": show_command,
        "hotkey": hotkey,
        "icon_index": icon_index,
        "shell_item_segments": segments,
        "source_path": source_path or "",
        "timestamp_source": timestamp_source,
        "content_sha256": hashlib.sha256(data).hexdigest(),
    }
    # FileVault resident recovery copies live under raw/recovered/lnk/
    src_norm = (source_path or "").replace("\\", "/").lower()
    if "/recovered/lnk/" in src_norm:
        unmapped["recovered_from_mft_resident"] = True
        unmapped["recovery_source"] = "mft_resident"
    # Flat leaf shell-item times for search (same values as last segment with times)
    for seg in reversed(segments):
        if any(k in seg for k in ("created_time", "modified_time", "accessed_time")):
            if "created_time" in seg:
                unmapped["shell_item_created_time"] = seg["created_time"]
            if "modified_time" in seg:
                unmapped["shell_item_modified_time"] = seg["modified_time"]
            if "accessed_time" in seg:
                unmapped["shell_item_accessed_time"] = seg["accessed_time"]
            break
    unmapped.update(string_fields)
    unmapped.update({k: v for k, v in link_info.items() if v not in (None, "")})
    unmapped.update(extra)

    if leaf_shell:
        unmapped["shell_type"] = leaf_shell
    nav = "\\".join(str(s.get("name", "")) for s in segments if s.get("name"))
    if nav:
        unmapped["navigation_path"] = nav
    has_ext = any(s.get("has_extension_blocks") for s in segments)
    if has_ext:
        unmapped["has_extension_blocks"] = True
        unmapped["miscellaneous"] = "NTFS file system"

    if primary:
        unmapped["mft_entry"] = primary["mft_entry"]
        unmapped["mft_sequence"] = primary["mft_sequence"]
        unmapped["mft_reference"] = primary["mft_reference"]

    source_mft = extract_source_mft_from_path(source_path)
    if source_mft:
        unmapped.update(source_mft)

    if warnings:
        unmapped["parse_warnings"] = warnings

    # Advertisement / MSI-style: LinkInfo often absent, IDList may be special
    if not path and not segments and "HasLinkInfo" not in str(flags_decoded):
        pass
    if flags_decoded.get("has_exp_string") and not path:
        warnings.append("possible_advertisement_or_special_link")
        unmapped["parse_warnings"] = warnings
        unmapped["miscellaneous"] = (
            (unmapped.get("miscellaneous") + "; " if unmapped.get("miscellaneous") else "")
            + "possible advertisement/special link"
        ).strip("; ")

    file_obj: dict[str, Any] = {
        "name": name or "unknown",
        "path": path,
        "type_id": type_id,
        # MS-SHLLINK ShellLinkHeader.FileSize — target size in bytes (not the .lnk itself)
        "size": int(file_size),
    }
    if header_create:
        file_obj["created_time"] = header_create
    if header_write:
        file_obj["modified_time"] = header_write
    if header_access:
        file_obj["accessed_time"] = header_access
    if type_id == 1 and name and "." in name:
        ext = name.rsplit(".", 1)[-1].lower()
        if ext:
            file_obj["ext"] = ext

    record: dict[str, Any] = {
        "class_uid": 1001,
        "type_uid": 100114,
        "activity_id": 14,
        "category_uid": 1,
        "severity_id": 1,
        "time": time_ms,
        "device": {"name": "unknown", "type_id": 0},
        "file": file_obj,
        "unmapped": unmapped,
        "metadata": {
            "version": "1.7.0",
            "product": {"name": "FindEvil LNK Parser", "version": "1.0"},
            "profiles": ["host"],
        },
    }

    username = extract_username_from_path(path) or extract_username_from_path(source_path)
    if username:
        record["actor"] = {"user": {"name": username}}

    return record


def parse_lnk_file(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    data = path.read_bytes()
    return parse_lnk_bytes(data, source_path=str(path))


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Parse Windows .lnk files to OCSF JSONL")
    parser.add_argument("input", help="Path to .lnk file")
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
        help="Write output to file instead of stdout",
    )
    args = parser.parse_args(argv)

    try:
        record = parse_lnk_file(args.input)
    except LnkParseError as exc:
        print(f"LNK parse failed: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Cannot read LNK: {exc}", file=sys.stderr)
        return 1

    if args.output == "json":
        text = json.dumps(record, indent=2)
    else:
        text = json.dumps(record, separators=(",", ":"))

    if args.out_file:
        Path(args.out_file).write_text(text + ("\n" if args.output == "jsonl" else ""), encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
