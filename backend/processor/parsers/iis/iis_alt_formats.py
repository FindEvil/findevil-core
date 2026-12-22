"""IIS alternate text formats: HTTPERR, IIS native, NCSA Common (spec v2 ticket 2)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .iis import (
    HTTP_CATEGORY_UID,
    HTTP_CLASS_UID,
    MAX_LINE_BYTES,
    OCSF_VERSION,
    OMIT_VALUE,
    SEVERITY_INFO,
    IisParseCounters,
    IisParseResult,
    IisStreamState,
    _activity_for_method_cached,
    _decode_line,
    _document_id_fast,
    _file_identity,
    _log_session_uid,
    _parse_int_fast,
    _parse_ipv6_zone,
    _read_physical_line,
    _site_id_from_sitename,
    _split_domain_user,
    _values_from_data_line,
    _w3c_time_to_ms_fast,
    split_fields,
)

NETWORK_CLASS_UID = 4001
NETWORK_ACTIVITY_FAIL = 4

# Microsoft HTTPERR default column order when #Fields is absent (HTTP Server API).
HTTPERR_DEFAULT_FIELDS: tuple[str, ...] = (
    "date",
    "time",
    "c-ip",
    "c-port",
    "s-ip",
    "s-port",
    "cs-version",
    "cs-method",
    "cs-uri",
    "sc-status",
    "s-siteid",
    "s-reason",
    "s-queuename",
)

_HTTPERR_KNOWN = frozenset(HTTPERR_DEFAULT_FIELDS) | frozenset(
    {
        "streamid",
        "streamid_ex",
        "transport",
        "fault-code",
        "extended-fault-code",
    }
)

# IIS Log File Format (comma-separated), Microsoft documented order.
_IIS_NATIVE_FIELD_COUNT = 15

_NCSA_RE = re.compile(
    r"^(?P<host>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<stamp>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+(?P<status>\S+)\s+(?P<size>\S+)\s*$'
)

_NCSA_REQUEST_RE = re.compile(
    r"^(?P<method>\S+)\s+(?P<target>\S+)(?:\s+(?P<version>\S+))?\s*$"
)

_IIS_NAME_HINT_RE = re.compile(
    r"(?i)^(?:u_)?(?:in)\d{6,8}(?:_x)?\.log$|^(?:u_)?(?:inetsv)\d+(?:_x)?\.log$"
)
_NCSA_NAME_HINT_RE = re.compile(
    r"(?i)^(?:u_)?(?:nc)\d{6,8}(?:_x)?\.log$|^(?:u_)?(?:ncsa)\d+(?:_x)?\.log$"
)
_HTTPERR_NAME_HINT_RE = re.compile(r"(?i)^httperr\d+\.log$")


def basename_suggests_httperr(name: str) -> bool:
    return _HTTPERR_NAME_HINT_RE.search(name) is not None


def basename_suggests_iis_native(name: str) -> bool:
    return _IIS_NAME_HINT_RE.search(name) is not None


def basename_suggests_ncsa(name: str) -> bool:
    return _NCSA_NAME_HINT_RE.search(name) is not None


def sniff_log_format(path: Path) -> str:
    """Return ``httperr``, ``w3c``, ``iis``, ``ncsa``, ``ibl``, or ``unknown``."""
    name = path.name
    if name.lower().endswith(".ibl"):
        return "ibl"
    try:
        with path.open("rb") as fh:
            sniff = fh.read(4096)
    except OSError:
        sniff = b""
    if sniff.startswith(b"\xef\xbb\xbf"):
        sniff = sniff[3:]
    try:
        text = sniff.decode("utf-8")
    except UnicodeDecodeError:
        text = sniff.decode("cp1252", errors="replace")
    for line in text.split("\n"):
        stripped = line.strip("\r")
        if stripped.startswith("#Software: Microsoft HTTP API"):
            return "httperr"
        if stripped.startswith("#Software: Microsoft Internet Information Services"):
            return "w3c"
    if basename_suggests_httperr(name):
        return "httperr"
    if basename_suggests_iis_native(name):
        return "iis"
    if basename_suggests_ncsa(name):
        return "ncsa"
    # Content heuristics for headerless samples without matching names.
    for line in text.split("\n"):
        stripped = line.strip("\r")
        if not stripped or stripped.startswith("#"):
            continue
        if _NCSA_RE.match(stripped):
            return "ncsa"
        if "," in stripped and _looks_like_iis_native_line(stripped):
            return "iis"
        break
    return "unknown"


def _looks_like_iis_native_line(line: str) -> bool:
    parts = [p.strip() for p in line.split(",")]
    if len(parts) < _IIS_NATIVE_FIELD_COUNT:
        return False
    # date MM/DD/YY and a method-ish token near the end
    date_tok = parts[2]
    method_tok = parts[12] if len(parts) > 12 else ""
    if "/" not in date_tok:
        return False
    return bool(method_tok) and method_tok.upper() in {
        "GET",
        "POST",
        "PUT",
        "HEAD",
        "OPTIONS",
        "DELETE",
        "TRACE",
        "PATCH",
        "CONNECT",
        "-",
    }


class _HttpErrSchema:
    __slots__ = (
        "field_count",
        "i_date",
        "i_time",
        "i_c_ip",
        "i_c_port",
        "i_s_ip",
        "i_s_port",
        "i_version",
        "i_method",
        "i_uri",
        "i_status",
        "i_siteid",
        "i_reason",
        "i_queuename",
        "custom_indices",
        "custom_names",
    )

    def __init__(self, names: list[str]) -> None:
        idx = {name: i for i, name in enumerate(names)}

        def ix(key: str) -> int:
            return idx.get(key, -1)

        custom_idxs: list[int] = []
        custom_names: list[str] = []
        for i, name in enumerate(names):
            if name not in _HTTPERR_KNOWN:
                custom_idxs.append(i)
                custom_names.append(name)
        self.field_count = len(names)
        self.i_date = ix("date")
        self.i_time = ix("time")
        self.i_c_ip = ix("c-ip")
        self.i_c_port = ix("c-port")
        self.i_s_ip = ix("s-ip")
        self.i_s_port = ix("s-port")
        self.i_version = ix("cs-version")
        self.i_method = ix("cs-method")
        self.i_uri = ix("cs-uri")
        self.i_status = ix("sc-status")
        self.i_siteid = ix("s-siteid")
        self.i_reason = ix("s-reason")
        self.i_queuename = ix("s-queuename")
        self.custom_indices = tuple(custom_idxs)
        self.custom_names = tuple(custom_names)


def _field_at(values: list[str], index: int) -> str | None:
    if index < 0 or index >= len(values):
        return None
    val = values[index]
    if not val or val == OMIT_VALUE:
        return None
    return val


def _split_uri(uri: str | None) -> tuple[str | None, str | None]:
    if not uri:
        return None, None
    if "?" not in uri:
        return uri, None
    path, query = uri.split("?", 1)
    return path or None, query or None


def iter_httperr_records(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState | None = None,
) -> Iterator[dict[str, Any]]:
    stream_state = state if state is not None else IisStreamState()
    counters = stream_state.counters
    if not input_path.is_file():
        stream_state.success = False
        stream_state.warnings.append("missing_file")
        return

    file_identity = _file_identity(input_path)
    software_version = ""
    header_date: str | None = None
    schema: _HttpErrSchema | None = None
    block_index = -1
    log_session = ""
    line_no_counter = 0
    log_file_name = input_path.name
    date_midnight_cache: dict[str, int] = {}
    doc_id_prefix = f"{case_name}|{system_name}|{file_identity}|".encode("utf-8")
    next_offset = [0]
    used_default_schema = False

    with input_path.open("rb", buffering=1024 * 1024) as handle:
        while True:
            raw, offset = _read_physical_line(handle, next_offset)
            if raw is None:
                break
            truncated_line = len(raw) >= MAX_LINE_BYTES
            if truncated_line:
                counters.lines_truncated += 1
            line, encoding_fallback = _decode_line(raw, counters)
            line_no_counter += 1
            if not line.strip():
                continue
            if line.startswith("#"):
                counters.directives_seen += 1
                if line.startswith("#Software:"):
                    software_version = line.split(":", 1)[1].strip()
                elif line.startswith("#Date:"):
                    header_date = line.split(":", 1)[1].strip()
                elif line.startswith("#Fields:"):
                    fields_body = line.split(":", 1)[1].strip()
                    schema = _HttpErrSchema(split_fields(fields_body))
                    block_index += 1
                    counters.header_blocks += 1
                    log_session = _log_session_uid(file_identity, block_index)
                    used_default_schema = False
                continue

            if schema is None:
                schema = _HttpErrSchema(list(HTTPERR_DEFAULT_FIELDS))
                block_index += 1
                counters.header_blocks += 1
                log_session = _log_session_uid(file_identity, block_index)
                used_default_schema = True

            values = _values_from_data_line(line)
            if len(values) != schema.field_count:
                counters.lines_skipped_field_mismatch += 1
                continue

            date_val = _field_at(values, schema.i_date)
            date_from_header = False
            date_for_time = date_val
            if date_val is None:
                date_from_header = bool(header_date)
                if header_date:
                    token = header_date.strip().split()
                    date_val = token[0] if token else header_date
                date_for_time = None

            time_part = _field_at(values, schema.i_time) or ""
            time_ms = _w3c_time_to_ms_fast(
                date_for_time,
                time_part,
                header_date,
                date_midnight_cache,
            )
            if time_ms is None:
                counters.lines_skipped_bad_time += 1
                continue

            method = _field_at(values, schema.i_method)
            status_code = _field_at(values, schema.i_status)
            has_method = bool(method)
            has_status = bool(status_code)
            reason = _field_at(values, schema.i_reason)
            queuename = _field_at(values, schema.i_queuename)
            siteid_raw = _field_at(values, schema.i_siteid)
            site_id = _parse_int_fast(siteid_raw)

            c_ip_raw = _field_at(values, schema.i_c_ip)
            c_ip, c_zone = _parse_ipv6_zone(c_ip_raw) if c_ip_raw else (None, None)
            c_port = _parse_int_fast(_field_at(values, schema.i_c_port))
            s_ip = _field_at(values, schema.i_s_ip)
            s_port = _parse_int_fast(_field_at(values, schema.i_s_port))
            cs_version = _field_at(values, schema.i_version)
            uri = _field_at(values, schema.i_uri)
            path, query = _split_uri(uri)

            iis_unmapped: dict[str, Any] = {
                "log_session_uid": log_session,
                "log_file": log_file_name,
                "line_no": line_no_counter,
            }
            if date_from_header:
                iis_unmapped["date_from_header"] = True
            if used_default_schema:
                iis_unmapped["httperr_default_fields"] = True
            if c_zone:
                iis_unmapped["c_ip_zone"] = c_zone
            if reason:
                iis_unmapped["s_reason"] = reason
            if queuename:
                iis_unmapped["s_queuename"] = queuename
            if site_id is not None:
                iis_unmapped["s_siteid"] = site_id
            elif siteid_raw:
                iis_unmapped.setdefault("custom", {})["s-siteid"] = siteid_raw
            if truncated_line:
                iis_unmapped["line_truncated"] = True
            if encoding_fallback:
                iis_unmapped["encoding_fallback"] = True

            custom: dict[str, str] = {}
            for idx, name in zip(schema.custom_indices, schema.custom_names):
                val = values[idx]
                if not val or val == OMIT_VALUE:
                    continue
                custom[name] = val
            if custom:
                iis_unmapped["custom"] = custom

            src_endpoint: dict[str, Any] = {}
            dst_endpoint: dict[str, Any] = {}
            if c_ip:
                src_endpoint["ip"] = c_ip
            if c_port is not None:
                src_endpoint["port"] = c_port
            if s_ip:
                dst_endpoint["ip"] = s_ip
            if s_port is not None:
                dst_endpoint["port"] = s_port

            metadata = {
                "version": OCSF_VERSION,
                "original_time": f"{date_val or ''} {time_part}".strip(),
                "product": {
                    "name": "HTTP API",
                    "vendor_name": "Microsoft",
                    "version": software_version or None,
                },
                "log_name": log_file_name,
                "log_format": "HTTPERR",
            }

            if has_method or has_status:
                activity_id, activity_name = _activity_for_method_cached(method or "")
                if not has_method:
                    activity_id, activity_name = 99, None
                status_int = _parse_int_fast(status_code)
                status_id = 1 if status_int is not None and status_int < 400 else 2
                type_uid = HTTP_CLASS_UID * 100 + activity_id
                http_request: dict[str, Any] = {}
                url_obj: dict[str, Any] = {}
                if path is not None:
                    url_obj["path"] = path
                if query is not None:
                    url_obj["query_string"] = query
                if url_obj:
                    http_request["url"] = url_obj
                if method:
                    http_request["http_method"] = method
                if cs_version:
                    http_request["version"] = cs_version
                http_response: dict[str, Any] = {}
                if status_int is not None:
                    http_response["code"] = status_int
                doc: dict[str, Any] = {
                    "class_uid": HTTP_CLASS_UID,
                    "type_uid": type_uid,
                    "activity_id": activity_id,
                    "category_uid": HTTP_CATEGORY_UID,
                    "severity_id": SEVERITY_INFO,
                    "time": time_ms,
                    "end_time": time_ms,
                    "status_code": str(status_code) if status_code else None,
                    "status_id": status_id,
                    "raw_data": line,
                    "metadata": metadata,
                    "unmapped": {"record_kind": "httperr", "iis": iis_unmapped},
                    "device": {
                        "hostname": system_name,
                        "name": system_name,
                        "type_id": 0,
                    },
                }
                if activity_name:
                    doc["activity_name"] = activity_name
                if reason:
                    doc["status_detail"] = reason
                if http_request:
                    doc["http_request"] = http_request
                if http_response:
                    doc["http_response"] = http_response
            else:
                type_uid = NETWORK_CLASS_UID * 100 + NETWORK_ACTIVITY_FAIL
                doc = {
                    "class_uid": NETWORK_CLASS_UID,
                    "type_uid": type_uid,
                    "activity_id": NETWORK_ACTIVITY_FAIL,
                    "category_uid": HTTP_CATEGORY_UID,
                    "severity_id": SEVERITY_INFO,
                    "time": time_ms,
                    "end_time": time_ms,
                    "raw_data": line,
                    "metadata": metadata,
                    "unmapped": {"record_kind": "httperr", "iis": iis_unmapped},
                    "device": {
                        "hostname": system_name,
                        "name": system_name,
                        "type_id": 0,
                    },
                }
                if reason:
                    doc["status_detail"] = reason

            if src_endpoint:
                doc["src_endpoint"] = src_endpoint
            if dst_endpoint:
                doc["dst_endpoint"] = dst_endpoint
            doc["_document_id"] = _document_id_fast(doc_id_prefix, offset)
            counters.records_emitted += 1
            yield doc


def parse_httperr_file(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    retain_records: bool = True,
) -> IisParseResult:
    state = IisStreamState()
    records: list[dict[str, Any]] = []
    for doc in iter_httperr_records(
        input_path,
        system_name=system_name,
        case_name=case_name,
        state=state,
    ):
        if retain_records:
            records.append(doc)
    return IisParseResult(
        records=records,
        counters=state.counters,
        success=state.success,
        warnings=state.warnings,
    )


def _parse_iis_native_date_time(date_part: str, time_part: str) -> tuple[int | None, str]:
    """Parse IIS-format local wall clock; return (utc-assumed ms, original text)."""
    original = f"{date_part} {time_part}".strip()
    for date_fmt in ("%m/%d/%y", "%m/%d/%Y"):
        for time_fmt in ("%H:%M:%S", "%H:%M:%S.%f", "%H:%M"):
            try:
                dt = datetime.strptime(f"{date_part} {time_part}", f"{date_fmt} {time_fmt}")
                dt = dt.replace(tzinfo=timezone.utc)
                return int(dt.timestamp() * 1000), original
            except ValueError:
                continue
    return None, original


def iter_iis_native_records(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState | None = None,
) -> Iterator[dict[str, Any]]:
    stream_state = state if state is not None else IisStreamState()
    counters = stream_state.counters
    if not input_path.is_file():
        stream_state.success = False
        stream_state.warnings.append("missing_file")
        return
    stream_state.warnings.append(
        "IIS log format times are local with unknown offset "
        "(unmapped.iis.time_basis=local_unknown_offset)"
    )

    file_identity = _file_identity(input_path)
    log_session = _log_session_uid(file_identity, 0)
    counters.header_blocks = 1
    line_no_counter = 0
    log_file_name = input_path.name
    doc_id_prefix = f"{case_name}|{system_name}|{file_identity}|".encode("utf-8")
    next_offset = [0]

    with input_path.open("rb", buffering=1024 * 1024) as handle:
        while True:
            raw, offset = _read_physical_line(handle, next_offset)
            if raw is None:
                break
            truncated_line = len(raw) >= MAX_LINE_BYTES
            if truncated_line:
                counters.lines_truncated += 1
            line, encoding_fallback = _decode_line(raw, counters)
            line_no_counter += 1
            if not line.strip() or line.startswith("#"):
                if line.startswith("#"):
                    counters.directives_seen += 1
                continue

            # Trailing commas are common in Microsoft's documented examples.
            parts = [p.strip() for p in line.split(",")]
            while parts and parts[-1] == "":
                parts.pop()
            if len(parts) < _IIS_NATIVE_FIELD_COUNT:
                counters.lines_skipped_field_mismatch += 1
                continue
            parts = parts[:_IIS_NATIVE_FIELD_COUNT]

            (
                c_ip_raw,
                username_raw,
                date_part,
                time_part,
                service,
                server_name,
                s_ip,
                time_taken,
                cs_bytes,
                sc_bytes,
                status_code,
                win32_status,
                method,
                target,
                params,
            ) = parts

            time_ms, original_time = _parse_iis_native_date_time(date_part, time_part)
            if time_ms is None:
                counters.lines_skipped_bad_time += 1
                continue

            c_ip, c_zone = _parse_ipv6_zone(c_ip_raw) if c_ip_raw and c_ip_raw != OMIT_VALUE else (None, None)
            user_name, user_domain = _split_domain_user(
                "" if username_raw == OMIT_VALUE else username_raw
            )
            method_val = None if method == OMIT_VALUE else method
            activity_id, activity_name = _activity_for_method_cached(method_val or "")
            status_int = _parse_int_fast(None if status_code == OMIT_VALUE else status_code)
            status_id = 1 if status_int is not None and status_int < 400 else 2
            taken_ms = _parse_int_fast(None if time_taken == OMIT_VALUE else time_taken)
            start_time = time_ms - taken_ms if taken_ms is not None else None

            path = None if target == OMIT_VALUE else target
            query = None if params == OMIT_VALUE else params

            iis_unmapped: dict[str, Any] = {
                "log_session_uid": log_session,
                "log_file": log_file_name,
                "line_no": line_no_counter,
                "time_basis": "local_unknown_offset",
            }
            if service and service != OMIT_VALUE:
                site_num = _site_id_from_sitename(service)
                if site_num is not None:
                    iis_unmapped["site_id"] = site_num
                else:
                    iis_unmapped["custom"] = {"s-sitename": service}
            if win32_status and win32_status != OMIT_VALUE:
                iis_unmapped["sc_win32_status"] = win32_status
            if c_zone:
                iis_unmapped["c_ip_zone"] = c_zone
            if truncated_line:
                iis_unmapped["line_truncated"] = True
            if encoding_fallback:
                iis_unmapped["encoding_fallback"] = True

            http_request: dict[str, Any] = {}
            url_obj: dict[str, Any] = {}
            if path is not None:
                url_obj["path"] = path
            if query is not None:
                url_obj["query_string"] = query
            if url_obj:
                http_request["url"] = url_obj
            if method_val:
                http_request["http_method"] = method_val
            cs_len = _parse_int_fast(None if cs_bytes == OMIT_VALUE else cs_bytes)
            if cs_len is not None:
                http_request["length"] = cs_len

            http_response: dict[str, Any] = {}
            if status_int is not None:
                http_response["code"] = status_int
            sc_len = _parse_int_fast(None if sc_bytes == OMIT_VALUE else sc_bytes)
            if sc_len is not None:
                http_response["length"] = sc_len
            if taken_ms is not None:
                http_response["latency"] = taken_ms

            device_hostname = (
                server_name if server_name and server_name != OMIT_VALUE else system_name
            )
            doc: dict[str, Any] = {
                "class_uid": HTTP_CLASS_UID,
                "type_uid": HTTP_CLASS_UID * 100 + activity_id,
                "activity_id": activity_id,
                "category_uid": HTTP_CATEGORY_UID,
                "severity_id": SEVERITY_INFO,
                "time": time_ms,
                "end_time": time_ms,
                "status_code": None if status_code == OMIT_VALUE else str(status_code),
                "status_id": status_id,
                "raw_data": line,
                "metadata": {
                    "version": OCSF_VERSION,
                    "original_time": original_time,
                    "product": {
                        "name": "Internet Information Services",
                        "vendor_name": "Microsoft",
                        "version": None,
                    },
                    "log_name": log_file_name,
                    "log_format": "IIS",
                },
                "unmapped": {"record_kind": "access", "iis": iis_unmapped},
                "device": {
                    "hostname": device_hostname,
                    "name": system_name,
                    "type_id": 0,
                },
            }
            if activity_name:
                doc["activity_name"] = activity_name
            if start_time is not None:
                doc["start_time"] = start_time
            if http_request:
                doc["http_request"] = http_request
            if http_response:
                doc["http_response"] = http_response
            if c_ip:
                doc["src_endpoint"] = {"ip": c_ip}
            if s_ip and s_ip != OMIT_VALUE:
                dst: dict[str, Any] = {"ip": s_ip}
                if service and service != OMIT_VALUE:
                    dst["svc_name"] = service
                doc["dst_endpoint"] = dst
            if user_name:
                actor_user: dict[str, Any] = {"name": user_name}
                if user_domain:
                    actor_user["domain"] = user_domain
                doc["actor"] = {"user": actor_user}

            doc["_document_id"] = _document_id_fast(doc_id_prefix, offset)
            counters.records_emitted += 1
            yield doc


def parse_iis_native_file(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    retain_records: bool = True,
) -> IisParseResult:
    state = IisStreamState()
    records: list[dict[str, Any]] = []
    for doc in iter_iis_native_records(
        input_path,
        system_name=system_name,
        case_name=case_name,
        state=state,
    ):
        if retain_records:
            records.append(doc)
    return IisParseResult(
        records=records,
        counters=state.counters,
        success=state.success,
        warnings=state.warnings,
    )


def _parse_ncsa_stamp(stamp: str) -> int | None:
    """Parse ``dd/Mon/yyyy:HH:MM:SS ±HHMM`` honoring the in-line offset."""
    stamp = stamp.strip()
    if len(stamp) < 20:
        return None
    # Split offset: last token after space, or glued ±HHMM
    if " " in stamp:
        body, offset = stamp.rsplit(" ", 1)
    else:
        # e.g. 08/Apr/2001:17:39:04-0800
        body, offset = stamp[:-5], stamp[-5:]
        if offset[0] not in "+-" and len(stamp) >= 26:
            body, offset = stamp[:-5], stamp[-5:]
    try:
        dt_naive = datetime.strptime(body, "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None
    if len(offset) != 5 or offset[0] not in "+-":
        return None
    try:
        sign = 1 if offset[0] == "+" else -1
        off_h = int(offset[1:3])
        off_m = int(offset[3:5])
    except ValueError:
        return None
    delta = timedelta(hours=off_h, minutes=off_m) * sign
    # stamp is local = UTC + offset → UTC = local - offset
    dt_utc = dt_naive.replace(tzinfo=timezone.utc) - delta
    return int(dt_utc.timestamp() * 1000)


def iter_ncsa_records(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState | None = None,
) -> Iterator[dict[str, Any]]:
    stream_state = state if state is not None else IisStreamState()
    counters = stream_state.counters
    if not input_path.is_file():
        stream_state.success = False
        stream_state.warnings.append("missing_file")
        return

    file_identity = _file_identity(input_path)
    log_session = _log_session_uid(file_identity, 0)
    counters.header_blocks = 1
    line_no_counter = 0
    log_file_name = input_path.name
    doc_id_prefix = f"{case_name}|{system_name}|{file_identity}|".encode("utf-8")
    next_offset = [0]

    with input_path.open("rb", buffering=1024 * 1024) as handle:
        while True:
            raw, offset = _read_physical_line(handle, next_offset)
            if raw is None:
                break
            truncated_line = len(raw) >= MAX_LINE_BYTES
            if truncated_line:
                counters.lines_truncated += 1
            line, encoding_fallback = _decode_line(raw, counters)
            line_no_counter += 1
            if not line.strip() or line.startswith("#"):
                if line.startswith("#"):
                    counters.directives_seen += 1
                continue

            match = _NCSA_RE.match(line.strip())
            if not match:
                counters.lines_skipped_field_mismatch += 1
                continue

            host = match.group("host")
            user_raw = match.group("user")
            stamp = match.group("stamp")
            request = match.group("request")
            status_code = match.group("status")
            size = match.group("size")

            time_ms = _parse_ncsa_stamp(stamp)
            if time_ms is None:
                counters.lines_skipped_bad_time += 1
                continue

            req = _NCSA_REQUEST_RE.match(request.strip()) if request else None
            method = req.group("method") if req else None
            target = req.group("target") if req else (request or None)
            version = req.group("version") if req else None
            path, query = _split_uri(target)

            if method == OMIT_VALUE:
                method = None
            activity_id, activity_name = _activity_for_method_cached(method or "")
            status_int = _parse_int_fast(None if status_code == OMIT_VALUE else status_code)
            status_id = 1 if status_int is not None and status_int < 400 else 2

            c_ip, c_zone = _parse_ipv6_zone(host) if host and host != OMIT_VALUE else (None, None)
            user_name, user_domain = _split_domain_user(
                "" if user_raw == OMIT_VALUE else user_raw
            )

            iis_unmapped: dict[str, Any] = {
                "log_session_uid": log_session,
                "log_file": log_file_name,
                "line_no": line_no_counter,
            }
            if c_zone:
                iis_unmapped["c_ip_zone"] = c_zone
            if truncated_line:
                iis_unmapped["line_truncated"] = True
            if encoding_fallback:
                iis_unmapped["encoding_fallback"] = True

            http_request: dict[str, Any] = {}
            url_obj: dict[str, Any] = {}
            if path is not None:
                url_obj["path"] = path
            if query is not None:
                url_obj["query_string"] = query
            if url_obj:
                http_request["url"] = url_obj
            if method:
                http_request["http_method"] = method
            if version:
                http_request["version"] = version

            http_response: dict[str, Any] = {}
            if status_int is not None:
                http_response["code"] = status_int
            sc_len = _parse_int_fast(None if size == OMIT_VALUE else size)
            if sc_len is not None:
                http_response["length"] = sc_len

            doc: dict[str, Any] = {
                "class_uid": HTTP_CLASS_UID,
                "type_uid": HTTP_CLASS_UID * 100 + activity_id,
                "activity_id": activity_id,
                "category_uid": HTTP_CATEGORY_UID,
                "severity_id": SEVERITY_INFO,
                "time": time_ms,
                "end_time": time_ms,
                "status_code": None if status_code == OMIT_VALUE else str(status_code),
                "status_id": status_id,
                "raw_data": line,
                "metadata": {
                    "version": OCSF_VERSION,
                    "original_time": stamp,
                    "product": {
                        "name": "Internet Information Services",
                        "vendor_name": "Microsoft",
                        "version": None,
                    },
                    "log_name": log_file_name,
                    "log_format": "NCSA",
                },
                "unmapped": {"record_kind": "access", "iis": iis_unmapped},
                "device": {
                    "hostname": system_name,
                    "name": system_name,
                    "type_id": 0,
                },
            }
            if activity_name:
                doc["activity_name"] = activity_name
            if http_request:
                doc["http_request"] = http_request
            if http_response:
                doc["http_response"] = http_response
            if c_ip:
                doc["src_endpoint"] = {"ip": c_ip}
            if user_name:
                actor_user = {"name": user_name}
                if user_domain:
                    actor_user["domain"] = user_domain
                doc["actor"] = {"user": actor_user}

            doc["_document_id"] = _document_id_fast(doc_id_prefix, offset)
            counters.records_emitted += 1
            yield doc


def parse_ncsa_file(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    retain_records: bool = True,
) -> IisParseResult:
    state = IisStreamState()
    records: list[dict[str, Any]] = []
    for doc in iter_ncsa_records(
        input_path,
        system_name=system_name,
        case_name=case_name,
        state=state,
    ):
        if retain_records:
            records.append(doc)
    return IisParseResult(
        records=records,
        counters=state.counters,
        success=state.success,
        warnings=state.warnings,
    )


def unsupported_ibl_result() -> IisParseResult:
    return IisParseResult(
        records=[],
        counters=IisParseCounters(),
        unsupported_reason="unsupported format",
        success=True,
        warnings=[],
    )
