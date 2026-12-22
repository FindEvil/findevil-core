"""Pure-Python Amcache.hve decoder.

Walks Inventory* and legacy File/Programs trees via :class:`HiveAccess` and
yields OCSF-aligned document dicts (File Query 5007 / Software Inventory Info
5020) plus counters. Does not talk to Elasticsearch or RegistryParser.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

from .hive import HiveAccess

# ANSSI, "Analysis of the AmCache", DFIR Summit 2019: SHA-1 covers at most the
# first 31_457_280 bytes (~30 MiB) of the file.
SHA1_PARTIAL_FILE_SIZE = 31_457_280

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
# LinkDate / InstallDate string: "MM/DD/YYYY HH:MM:SS"
_DATE_STRING_RE = re.compile(
    r"^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4})\s+([0-9]{1,2}):([0-9]{2}):([0-9]{2})$"
)

# FILETIME epoch: 1601-01-01 UTC
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# Legacy File value names (hex ids) — meanings only where plaso's published
# value map (Apache-2.0, reference only) and ANSSI 2019 agree. See A6.
_LEGACY_FILE_VALUE_MAP = {
    "0": "product_name",
    "1": "company_name",
    "5": "version",
    "6": "size",
    "c": "description",
    "15": "path",
    "100": "program_id",
    "101": "file_id",
}

# Legacy Programs value names.
_LEGACY_PROGRAM_VALUE_MAP = {
    "0": "name",
    "1": "version",
    "2": "publisher",
    "6": "entry_type",
    "7": "uninstall_key",
    "d": "file_paths",
    "f": "product_code",
    "10": "package_code",
    "11": "msi_product_code",
    "12": "msi_package_code",
}

METADATA = {
    "version": "1.7.0",
    "product": {"name": "FindEvil Amcache Parser", "version": "1.0"},
    "profiles": ["host"],
}


@dataclass
class AmcacheCounters:
    """Decode counters for parsed_data / tests."""

    amcache_files: int = 0
    amcache_programs: int = 0
    amcache_bad_file_id: int = 0
    amcache_skipped_truncated: int = 0
    amcache_errors: int = 0

    def as_dict(self) -> Dict[str, int]:
        return {
            "amcache_files": self.amcache_files,
            "amcache_programs": self.amcache_programs,
            "amcache_bad_file_id": self.amcache_bad_file_id,
            "amcache_skipped_truncated": self.amcache_skipped_truncated,
            "amcache_errors": self.amcache_errors,
        }


@dataclass
class _ProgramInfo:
    name: Optional[str] = None
    publisher: Optional[str] = None
    version: Optional[str] = None


def decode_amcache(
    hive: HiveAccess,
    *,
    case_name: str = "",
    system_name: str = "WS-01",
    source_path: str = "",
    hive_source: str = "primary",
    recovered_from_logs: bool = False,
) -> Tuple[List[Dict[str, Any]], AmcacheCounters]:
    """Decode Amcache entries from ``hive``.

    Returns ``(documents, counters)``. Both inventory and legacy formats are
    decoded when both exist. Never raises for missing Amcache keys.
    """
    counters = AmcacheCounters()
    docs = list(
        iter_amcache(
            hive,
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
            hive_source=hive_source,
            recovered_from_logs=recovered_from_logs,
            counters=counters,
        )
    )
    return docs, counters


def iter_amcache(
    hive: HiveAccess,
    *,
    case_name: str = "",
    system_name: str = "WS-01",
    source_path: str = "",
    hive_source: str = "primary",
    recovered_from_logs: bool = False,
    counters: Optional[AmcacheCounters] = None,
) -> Iterator[Dict[str, Any]]:
    """Yield documents one at a time (same kwargs as :func:`decode_amcache`).

    Program index is loaded first so file entries can resolve ProgramId.
    Pass a shared ``counters`` object to accumulate counts while iterating.
    """
    if counters is None:
        counters = AmcacheCounters()

    root = hive.open_key("Root")
    if root is None:
        return

    programs = _load_program_index(hive, counters)
    yield from _iter_inventory_programs(
        hive,
        counters,
        case_name=case_name,
        system_name=system_name,
        source_path=source_path,
        hive_source=hive_source,
        recovered_from_logs=recovered_from_logs,
    )
    yield from _iter_legacy_programs(
        hive,
        counters,
        case_name=case_name,
        system_name=system_name,
        source_path=source_path,
        hive_source=hive_source,
        recovered_from_logs=recovered_from_logs,
    )
    yield from _iter_inventory_files(
        hive,
        counters,
        programs,
        case_name=case_name,
        system_name=system_name,
        source_path=source_path,
        hive_source=hive_source,
        recovered_from_logs=recovered_from_logs,
    )
    yield from _iter_legacy_files(
        hive,
        counters,
        programs,
        case_name=case_name,
        system_name=system_name,
        source_path=source_path,
        hive_source=hive_source,
        recovered_from_logs=recovered_from_logs,
    )


def normalize_file_id(raw: Any, counters: AmcacheCounters) -> Tuple[Optional[str], Optional[str]]:
    """Normalize Amcache FileId / legacy 101 to a bare SHA-1.

    Strip a leading ``0000`` only when exactly 40 hex chars remain. Returns
    ``(sha1_lower_or_None, raw_string_or_None)``. When FileId is present but
    empty, odd-length, or non-hex: no hash, raw kept, ``amcache_bad_file_id`` +1.
    A missing value (``None``) is not a bad FileId.
    """
    if raw is None:
        return None, None
    if isinstance(raw, bytes):
        try:
            original = raw.decode("utf-8", errors="replace")
        except Exception:
            original = raw.hex()
    else:
        original = str(raw)
    # YARP REG_SZ values often include a trailing NUL; strip before hex checks.
    text = _strip_sz(original)
    if not text:
        counters.amcache_bad_file_id += 1
        return None, original

    candidate = text
    if candidate.lower().startswith("0000") and len(candidate) == 44:
        rest = candidate[4:]
        if _HEX40_RE.fullmatch(rest):
            return rest.lower(), text

    if _HEX40_RE.fullmatch(candidate):
        return candidate.lower(), text

    counters.amcache_bad_file_id += 1
    return None, text


def parse_link_date_string(raw: Any) -> Tuple[Optional[str], Optional[str]]:
    """Parse ``MM/DD/YYYY HH:MM:SS`` to ISO UTC; keep raw string always."""
    if raw is None:
        return None, None
    text = _strip_sz(str(raw))
    if not text:
        return None, None
    match = _DATE_STRING_RE.match(text)
    if not match:
        return None, text
    month, day, year, hour, minute, second = (int(g) for g in match.groups())
    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None, text
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), text


def parse_posix_seconds(raw: Any) -> Optional[str]:
    """Parse a DWORD/QWORD epoch-seconds value to ISO UTC."""
    value = _as_int(raw)
    if value is None or value <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_filetime(raw: Any) -> Optional[str]:
    """Parse a Windows FILETIME (100-ns since 1601) to ISO UTC."""
    from datetime import timedelta

    value = _as_int(raw)
    if value is None or value <= 0:
        return None
    try:
        # FILETIME is 100-nanosecond intervals; timedelta uses microseconds.
        dt = _FILETIME_EPOCH + timedelta(microseconds=value // 10)
    except (OverflowError, OSError, ValueError):
        return None
    if dt.year < 1602 or dt.year > 9999:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_int(raw: Any) -> Optional[int]:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, bytes):
        if len(raw) in (4, 8):
            return int.from_bytes(raw, "little", signed=False)
        try:
            return int(raw.decode("ascii").strip())
        except Exception:
            return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text)
    except ValueError:
        return None


def _strip_sz(text: str) -> str:
    """Strip whitespace and embedded NULs from registry string values."""
    return text.replace("\x00", "").strip()


def _as_str(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            text = raw.hex()
    else:
        text = str(raw)
    text = _strip_sz(text)
    return text or None


def _as_boolish(raw: Any) -> Optional[bool]:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, int):
        return bool(raw)
    text = str(raw).strip().lower()
    if text in {"1", "true", "yes"}:
        return True
    if text in {"0", "false", "no"}:
        return False
    return None


def _basename(path: Optional[str], name: Optional[str] = None) -> Optional[str]:
    if name:
        return name
    if not path:
        return None
    cleaned = path.replace("/", "\\").rstrip("\\")
    if "\\" in cleaned:
        return cleaned.rsplit("\\", 1)[-1]
    return cleaned


def _time_fields(last_write: Optional[datetime]) -> Tuple[Optional[int], Optional[str]]:
    if last_write is None:
        return None, None
    if last_write.tzinfo is None:
        last_write = last_write.replace(tzinfo=timezone.utc)
    else:
        last_write = last_write.astimezone(timezone.utc)
    millis = int(last_write.timestamp() * 1000)
    iso = last_write.strftime("%Y-%m-%dT%H:%M:%S.") + f"{last_write.microsecond // 1000:03d}Z"
    return millis, iso


def _ordered_doc(parts: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Build a doc dict preserving insertion order (A5)."""
    out: Dict[str, Any] = {}
    for key, value in parts:
        if value is None:
            continue
        out[key] = value
    return out


def _device(system_name: str) -> Dict[str, Any]:
    host = system_name or "WS-01"
    return {"name": host, "hostname": host, "type_id": 0}


def _load_program_index(hive: HiveAccess, counters: AmcacheCounters) -> Dict[str, _ProgramInfo]:
    index: Dict[str, _ProgramInfo] = {}
    inv = hive.open_key(r"Root\InventoryApplication")
    if inv is not None:
        for name, sub in hive.list_subkeys(inv):
            try:
                values = hive.read_values(sub)
                program_id = _as_str(values.get("ProgramId")) or name
                index[program_id] = _ProgramInfo(
                    name=_as_str(values.get("Name")),
                    publisher=_as_str(values.get("Publisher")),
                    version=_as_str(values.get("Version")),
                )
            except Exception:
                counters.amcache_errors += 1
    programs = hive.open_key(r"Root\Programs")
    if programs is not None:
        for name, sub in hive.list_subkeys(programs):
            try:
                values = hive.read_values(sub)
                # Key name is typically the ProgramId; value "0" may also hold a name.
                program_id = name
                info = index.get(program_id, _ProgramInfo())
                if info.name is None:
                    info.name = _as_str(values.get("0"))
                if info.version is None:
                    info.version = _as_str(values.get("1"))
                if info.publisher is None:
                    info.publisher = _as_str(values.get("2"))
                index[program_id] = info
            except Exception:
                counters.amcache_errors += 1
    return index


def _iter_inventory_programs(
    hive: HiveAccess,
    counters: AmcacheCounters,
    *,
    case_name: str,
    system_name: str,
    source_path: str,
    hive_source: str,
    recovered_from_logs: bool,
) -> Iterator[Dict[str, Any]]:
    key = hive.open_key(r"Root\InventoryApplication")
    if key is None:
        return
    for _name, sub in hive.list_subkeys(key):
        try:
            values = hive.read_values(sub)
            last_write = hive.key_last_write(sub)
            key_path = hive.key_path(sub)
            time_ms, ts_iso = _time_fields(last_write)
            name = _as_str(values.get("Name"))
            version = _as_str(values.get("Version"))
            publisher = _as_str(values.get("Publisher"))
            program_id = _as_str(values.get("ProgramId")) or _name
            install_iso, install_raw = parse_link_date_string(values.get("InstallDate"))
            user_sid = _as_str(values.get("UserSid"))

            unmapped: Dict[str, Any] = {
                "entry_kind": "inventory_application",
                "format": "inventory",
                "key_path": key_path,
                "program_id": program_id,
            }
            if last_write is not None:
                unmapped["key_last_write"] = last_write.strftime("%Y-%m-%dT%H:%M:%SZ")
            if install_iso:
                unmapped["install_date"] = install_iso
            elif install_raw:
                unmapped["install_date"] = install_raw
            root_dir = _as_str(values.get("RootDirPath"))
            if root_dir:
                unmapped["root_dir_path"] = root_dir
            uninstall = _as_str(values.get("UninstallString"))
            if uninstall:
                unmapped["uninstall_string"] = uninstall
            if user_sid:
                unmapped["user_sid"] = user_sid
            if hive_source:
                unmapped["hive_source"] = hive_source
            unmapped["recovered_from_logs"] = bool(recovered_from_logs)

            package: Dict[str, Any] = {}
            if name:
                package["name"] = name
            if version:
                package["version"] = version
            if publisher:
                package["vendor_name"] = publisher

            doc = _ordered_doc(
                [
                    ("class_uid", 5020),
                    ("type_uid", 502002),
                    ("activity_id", 2),
                    ("category_uid", 5),
                    ("severity_id", 1),
                    ("metadata", dict(METADATA)),
                    ("package", package or None),
                    ("device", _device(system_name)),
                    ("time", time_ms),
                    ("@timestamp", ts_iso),
                    ("unmapped", unmapped),
                    ("type", "amcache"),
                    ("case_name", case_name or None),
                    ("system_name", system_name or None),
                    ("source_path", source_path or None),
                    ("hive_source", hive_source or None),
                    ("recovered_from_logs", bool(recovered_from_logs)),
                ]
            )
            counters.amcache_programs += 1
            yield doc
        except Exception:
            counters.amcache_errors += 1


def _iter_legacy_programs(
    hive: HiveAccess,
    counters: AmcacheCounters,
    *,
    case_name: str,
    system_name: str,
    source_path: str,
    hive_source: str,
    recovered_from_logs: bool,
) -> Iterator[Dict[str, Any]]:
    key = hive.open_key(r"Root\Programs")
    if key is None:
        return
    for name, sub in hive.list_subkeys(key):
        try:
            values = hive.read_values(sub)
            last_write = hive.key_last_write(sub)
            key_path = hive.key_path(sub)
            time_ms, ts_iso = _time_fields(last_write)

            mapped: Dict[str, Optional[str]] = {}
            for value_name, attr in _LEGACY_PROGRAM_VALUE_MAP.items():
                if value_name in values:
                    mapped[attr] = _as_str(values.get(value_name))

            unmapped: Dict[str, Any] = {
                "entry_kind": "legacy_program",
                "format": "legacy",
                "key_path": key_path,
                "program_id": name,
            }
            if last_write is not None:
                unmapped["key_last_write"] = last_write.strftime("%Y-%m-%dT%H:%M:%SZ")
            for attr in (
                "entry_type",
                "uninstall_key",
                "file_paths",
                "product_code",
                "package_code",
                "msi_product_code",
                "msi_package_code",
            ):
                if mapped.get(attr):
                    unmapped[attr] = mapped[attr]
            if hive_source:
                unmapped["hive_source"] = hive_source
            unmapped["recovered_from_logs"] = bool(recovered_from_logs)

            package: Dict[str, Any] = {}
            if mapped.get("name"):
                package["name"] = mapped["name"]
            if mapped.get("version"):
                package["version"] = mapped["version"]
            if mapped.get("publisher"):
                package["vendor_name"] = mapped["publisher"]

            doc = _ordered_doc(
                [
                    ("class_uid", 5020),
                    ("type_uid", 502002),
                    ("activity_id", 2),
                    ("category_uid", 5),
                    ("severity_id", 1),
                    ("metadata", dict(METADATA)),
                    ("package", package or None),
                    ("device", _device(system_name)),
                    ("time", time_ms),
                    ("@timestamp", ts_iso),
                    ("unmapped", unmapped),
                    ("type", "amcache"),
                    ("case_name", case_name or None),
                    ("system_name", system_name or None),
                    ("source_path", source_path or None),
                    ("hive_source", hive_source or None),
                    ("recovered_from_logs", bool(recovered_from_logs)),
                ]
            )
            counters.amcache_programs += 1
            yield doc
        except Exception:
            counters.amcache_errors += 1


def _iter_inventory_files(
    hive: HiveAccess,
    counters: AmcacheCounters,
    programs: Mapping[str, _ProgramInfo],
    *,
    case_name: str,
    system_name: str,
    source_path: str,
    hive_source: str,
    recovered_from_logs: bool,
) -> Iterator[Dict[str, Any]]:
    key = hive.open_key(r"Root\InventoryApplicationFile")
    if key is None:
        return
    for _name, sub in hive.list_subkeys(key):
        try:
            values = hive.read_values(sub)
            last_write = hive.key_last_write(sub)
            key_path = hive.key_path(sub)
            time_ms, ts_iso = _time_fields(last_write)

            path = _as_str(values.get("LowerCaseLongPath")) or _as_str(values.get("Name"))
            file_name = _as_str(values.get("Name")) or _basename(path)
            size = _as_int(values.get("Size"))
            version = _as_str(values.get("ProductVersion")) or _as_str(
                values.get("BinFileVersion")
            )
            company = _as_str(values.get("Publisher"))
            program_id = _as_str(values.get("ProgramId"))
            sha1, file_id_raw = normalize_file_id(values.get("FileId"), counters)
            link_iso, link_raw = parse_link_date_string(values.get("LinkDate"))
            install_iso, install_raw = parse_link_date_string(values.get("InstallDate"))

            file_obj: Dict[str, Any] = {"type_id": 1}
            if file_name:
                file_obj["name"] = file_name
            if path:
                file_obj["path"] = path
            if size is not None:
                file_obj["size"] = size
            if version:
                file_obj["version"] = version
            if company:
                file_obj["company_name"] = company
            if sha1:
                file_obj["hashes"] = [
                    {"algorithm_id": 2, "algorithm": "SHA-1", "value": sha1}
                ]

            unmapped: Dict[str, Any] = {
                "entry_kind": "inventory_application_file",
                "format": "inventory",
                "key_path": key_path,
            }
            if last_write is not None:
                unmapped["key_last_write"] = last_write.strftime("%Y-%m-%dT%H:%M:%SZ")
            if file_id_raw is not None:
                unmapped["file_id_raw"] = file_id_raw
            if program_id:
                unmapped["program_id"] = program_id
                resolved = programs.get(program_id)
                if resolved and resolved.name:
                    unmapped["program_name"] = resolved.name
                if resolved and resolved.publisher and not company:
                    # Prefer file Publisher; else resolved program publisher for context.
                    unmapped["program_publisher"] = resolved.publisher
                elif resolved and resolved.publisher:
                    unmapped["program_publisher"] = resolved.publisher
            if link_iso:
                unmapped["link_date"] = link_iso
            elif link_raw:
                unmapped["link_date"] = link_raw
            if install_iso:
                unmapped["install_date"] = install_iso
            elif install_raw:
                unmapped["install_date"] = install_raw
            binary_type = _as_str(values.get("BinaryType"))
            if binary_type:
                unmapped["binary_type"] = binary_type
            product_name = _as_str(values.get("ProductName"))
            if product_name:
                unmapped["product_name"] = product_name
            is_os = _as_boolish(values.get("IsOsComponent"))
            if is_os is not None:
                unmapped["is_os_component"] = is_os
            long_path_hash = _as_str(values.get("LongPathHash"))
            if long_path_hash:
                unmapped["long_path_hash"] = long_path_hash
            usn = _as_int(values.get("Usn"))
            if usn is not None:
                unmapped["usn"] = usn
            if size is not None and size > SHA1_PARTIAL_FILE_SIZE:
                unmapped["sha1_partial_file"] = True
            if hive_source:
                unmapped["hive_source"] = hive_source
            unmapped["recovered_from_logs"] = bool(recovered_from_logs)

            doc = _ordered_doc(
                [
                    ("class_uid", 5007),
                    ("type_uid", 500701),
                    ("activity_id", 1),
                    ("category_uid", 5),
                    ("severity_id", 1),
                    ("query_result_id", 1),
                    ("metadata", dict(METADATA)),
                    ("file", file_obj),
                    ("device", _device(system_name)),
                    ("time", time_ms),
                    ("@timestamp", ts_iso),
                    ("unmapped", unmapped),
                    ("type", "amcache"),
                    ("case_name", case_name or None),
                    ("system_name", system_name or None),
                    ("source_path", source_path or None),
                    ("hive_source", hive_source or None),
                    ("recovered_from_logs", bool(recovered_from_logs)),
                ]
            )
            counters.amcache_files += 1
            yield doc
        except Exception:
            counters.amcache_errors += 1


def _legacy_file_reference(key_name: str) -> Optional[str]:
    """Decode legacy File subkey name to an NTFS file reference string when possible."""
    try:
        if "0000" in key_name:
            sequence_number, mft_entry = key_name.split("0000", 1)
            return f"{int(mft_entry, 16)}-{int(sequence_number, 16)}"
        return str(int(key_name, 16))
    except (ValueError, TypeError):
        return None


def _iter_legacy_files(
    hive: HiveAccess,
    counters: AmcacheCounters,
    programs: Mapping[str, _ProgramInfo],
    *,
    case_name: str,
    system_name: str,
    source_path: str,
    hive_source: str,
    recovered_from_logs: bool,
) -> Iterator[Dict[str, Any]]:
    file_root = hive.open_key(r"Root\File")
    if file_root is None:
        return
    for _volume_name, volume_key in hive.list_subkeys(file_root):
        for entry_name, entry_key in hive.list_subkeys(volume_key):
            try:
                values = hive.read_values(entry_key)
                last_write = hive.key_last_write(entry_key)
                key_path = hive.key_path(entry_key)
                time_ms, ts_iso = _time_fields(last_write)

                mapped: Dict[str, Any] = {}
                for value_name, attr in _LEGACY_FILE_VALUE_MAP.items():
                    if value_name in values:
                        mapped[attr] = values.get(value_name)

                path = _as_str(mapped.get("path"))
                file_name = _basename(path)
                size = _as_int(mapped.get("size"))
                version = _as_str(mapped.get("version"))
                company = _as_str(mapped.get("company_name"))
                program_id = _as_str(mapped.get("program_id"))
                sha1, file_id_raw = normalize_file_id(mapped.get("file_id"), counters)
                link_iso = parse_posix_seconds(values.get("f"))

                file_obj: Dict[str, Any] = {"type_id": 1}
                if file_name:
                    file_obj["name"] = file_name
                if path:
                    file_obj["path"] = path
                if size is not None:
                    file_obj["size"] = size
                if version:
                    file_obj["version"] = version
                if company:
                    file_obj["company_name"] = company
                if sha1:
                    file_obj["hashes"] = [
                        {"algorithm_id": 2, "algorithm": "SHA-1", "value": sha1}
                    ]

                unmapped: Dict[str, Any] = {
                    "entry_kind": "legacy_file",
                    "format": "legacy",
                    "key_path": key_path,
                }
                if last_write is not None:
                    unmapped["key_last_write"] = last_write.strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    )
                if file_id_raw is not None:
                    unmapped["file_id_raw"] = file_id_raw
                if program_id:
                    unmapped["program_id"] = program_id
                    resolved = programs.get(program_id)
                    if resolved and resolved.name:
                        unmapped["program_name"] = resolved.name
                    if resolved and resolved.publisher:
                        unmapped["program_publisher"] = resolved.publisher
                if link_iso:
                    unmapped["link_date"] = link_iso
                product_name = _as_str(mapped.get("product_name"))
                if product_name:
                    unmapped["product_name"] = product_name
                description = _as_str(mapped.get("description"))
                if description:
                    unmapped["description"] = description
                file_ref = _legacy_file_reference(entry_name)
                if file_ref:
                    unmapped["file_reference"] = file_ref
                # A6: legacy timestamp values stay neutrally named.
                for value_name, field_name in (
                    ("11", "legacy_time_11"),
                    ("12", "legacy_time_12"),
                    ("17", "legacy_time_17"),
                ):
                    if value_name in values:
                        iso = parse_filetime(values.get(value_name))
                        if iso:
                            unmapped[field_name] = iso
                if size is not None and size > SHA1_PARTIAL_FILE_SIZE:
                    unmapped["sha1_partial_file"] = True
                if hive_source:
                    unmapped["hive_source"] = hive_source
                unmapped["recovered_from_logs"] = bool(recovered_from_logs)

                doc = _ordered_doc(
                    [
                        ("class_uid", 5007),
                        ("type_uid", 500701),
                        ("activity_id", 1),
                        ("category_uid", 5),
                        ("severity_id", 1),
                        ("query_result_id", 1),
                        ("metadata", dict(METADATA)),
                        ("file", file_obj),
                        ("device", _device(system_name)),
                        ("time", time_ms),
                        ("@timestamp", ts_iso),
                        ("unmapped", unmapped),
                        ("type", "amcache"),
                        ("case_name", case_name or None),
                        ("system_name", system_name or None),
                        ("source_path", source_path or None),
                        ("hive_source", hive_source or None),
                        ("recovered_from_logs", bool(recovered_from_logs)),
                    ]
                )
                counters.amcache_files += 1
                yield doc
            except Exception:
                counters.amcache_errors += 1
