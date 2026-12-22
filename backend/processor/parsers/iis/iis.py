"""Stream IIS family logs (W3C, HTTPERR, IIS, NCSA) into OCSF 1.7.0 records."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Iterator

logger = logging.getLogger(__name__)

OCSF_VERSION = "1.7.0"
HTTP_CLASS_UID = 4002
HTTP_CATEGORY_UID = 4
SEVERITY_INFO = 1

MAX_LINE_BYTES = 1_048_576
OMIT_VALUE = "-"
_MISSING_INDEX = -1

_METHOD_TO_ACTIVITY_ID: dict[str, int] = {
    "CONNECT": 1,
    "DELETE": 2,
    "GET": 3,
    "HEAD": 4,
    "OPTIONS": 5,
    "POST": 6,
    "PUT": 7,
    "TRACE": 8,
    "PATCH": 9,
    "PROPFIND": 10,
    "PROPPATCH": 11,
    "MKCOL": 12,
    "COPY": 13,
    "MOVE": 14,
    "LOCK": 15,
    "UNLOCK": 16,
    "SEARCH": 17,
}

W3C_KNOWN_FIELDS = frozenset(
    {
        "date",
        "time",
        "s-sitename",
        "s-computername",
        "s-ip",
        "cs-method",
        "cs-uri-stem",
        "cs-uri-query",
        "s-port",
        "cs-username",
        "c-ip",
        "cs-version",
        "cs(User-Agent)",
        "cs(Cookie)",
        "cs(Referer)",
        "cs-host",
        "sc-status",
        "sc-substatus",
        "sc-win32-status",
        "sc-bytes",
        "cs-bytes",
        "time-taken",
    }
)


@dataclass
class IisParseCounters:
    records_emitted: int = 0
    lines_skipped_field_mismatch: int = 0
    lines_skipped_bad_time: int = 0
    lines_truncated: int = 0
    encoding_fallback_lines: int = 0
    directives_seen: int = 0
    header_blocks: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "records_emitted": self.records_emitted,
            "lines_skipped_field_mismatch": self.lines_skipped_field_mismatch,
            "lines_skipped_bad_time": self.lines_skipped_bad_time,
            "lines_truncated": self.lines_truncated,
            "encoding_fallback_lines": self.encoding_fallback_lines,
            "directives_seen": self.directives_seen,
            "header_blocks": self.header_blocks,
        }


@dataclass
class IisParseResult:
    records: list[dict[str, Any]]
    counters: IisParseCounters
    unsupported_reason: str | None = None
    success: bool = True
    warnings: list[str] = field(default_factory=list)


@dataclass
class IisStreamState:
    counters: IisParseCounters = field(default_factory=IisParseCounters)
    warnings: list[str] = field(default_factory=list)
    unsupported_reason: str | None = None
    success: bool = True


def _decode_line(raw: bytes, counters: IisParseCounters) -> tuple[str, bool]:
    try:
        return raw.decode("ascii"), False
    except UnicodeDecodeError:
        try:
            return raw.decode("utf-8"), False
        except UnicodeDecodeError:
            counters.encoding_fallback_lines += 1
            return raw.decode("cp1252"), True


def _read_physical_line(handle: BinaryIO, next_offset: list[int]) -> tuple[bytes | None, int]:
    """Read one line; return (payload without EOL, start_offset)."""
    start = next_offset[0]
    raw = handle.readline()
    if not raw:
        return None, start
    next_offset[0] = start + len(raw)
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    if len(raw) > MAX_LINE_BYTES:
        raw = raw[:MAX_LINE_BYTES]
    return raw, start


def _values_from_data_line(line: str) -> list[str]:
    if not line:
        return []
    body = line
    if body[0] == " " or body[-1] == " ":
        body = body.strip()
        if not body:
            return []
    if "  " not in body:
        return body.split(" ")
    return split_fields(body)


def split_fields(line: str) -> list[str]:
    """Split on runs of ASCII space only (spec v2)."""
    if not line:
        return []
    stripped = line.strip()
    if not stripped:
        return []
    if "  " not in stripped:
        return stripped.split(" ")
    out: list[str] = []
    i = 0
    n = len(stripped)
    while i < n:
        while i < n and stripped[i] == " ":
            i += 1
        if i >= n:
            break
        j = i
        while j < n and stripped[j] != " ":
            j += 1
        out.append(stripped[i:j])
        i = j
    return out


@dataclass(frozen=True)
class _W3cSchema:
    """Precomputed field indices for one active ``#Fields`` block."""

    field_count: int
    i_date: int
    i_time: int
    i_method: int
    i_stem: int
    i_query: int
    i_c_ip: int
    i_s_ip: int
    i_s_port: int
    i_user: int
    i_ua: int
    i_ref: int
    i_cookie: int
    i_host: int
    i_version: int
    i_status: int
    i_sub: int
    i_win32: int
    i_cs_bytes: int
    i_sc_bytes: int
    i_taken: int
    i_sitename: int
    i_computer: int
    custom_indices: tuple[int, ...]
    custom_names: tuple[str, ...]

    @classmethod
    def from_field_names(cls, names: list[str]) -> _W3cSchema:
        idx = {name: i for i, name in enumerate(names)}
        custom_idxs: list[int] = []
        custom_names: list[str] = []
        for i, name in enumerate(names):
            if name not in W3C_KNOWN_FIELDS:
                custom_idxs.append(i)
                custom_names.append(name)

        def ix(key: str) -> int:
            return idx.get(key, _MISSING_INDEX)

        return cls(
            field_count=len(names),
            i_date=ix("date"),
            i_time=ix("time"),
            i_method=ix("cs-method"),
            i_stem=ix("cs-uri-stem"),
            i_query=ix("cs-uri-query"),
            i_c_ip=ix("c-ip"),
            i_s_ip=ix("s-ip"),
            i_s_port=ix("s-port"),
            i_user=ix("cs-username"),
            i_ua=ix("cs(User-Agent)"),
            i_ref=ix("cs(Referer)"),
            i_cookie=ix("cs(Cookie)"),
            i_host=ix("cs-host"),
            i_version=ix("cs-version"),
            i_status=ix("sc-status"),
            i_sub=ix("sc-substatus"),
            i_win32=ix("sc-win32-status"),
            i_cs_bytes=ix("cs-bytes"),
            i_sc_bytes=ix("sc-bytes"),
            i_taken=ix("time-taken"),
            i_sitename=ix("s-sitename"),
            i_computer=ix("s-computername"),
            custom_indices=tuple(custom_idxs),
            custom_names=tuple(custom_names),
        )


def _field_value(values: list[str], index: int) -> str | None:
    if index < 0 or index >= len(values):
        return None
    val = values[index]
    if not val or val == OMIT_VALUE:
        return None
    return val


def _parse_int_fast(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _time_of_day_ms(time_part: str) -> int | None:
    if len(time_part) != 8 or time_part[2] != ":" or time_part[5] != ":":
        return None
    try:
        hour = int(time_part[0:2])
        minute = int(time_part[3:5])
        second = int(time_part[6:8])
    except ValueError:
        return None
    return ((hour * 60 + minute) * 60 + second) * 1000


def _midnight_utc_ms(date_part: str) -> int | None:
    if len(date_part) != 10 or date_part[4] != "-":
        return None
    try:
        year = int(date_part[0:4])
        month = int(date_part[5:7])
        day = int(date_part[8:10])
        dt = datetime(year, month, day, 0, 0, 0, tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return None


def _w3c_time_to_ms_fast(
    date_part: str | None,
    time_part: str,
    header_date: str | None,
    date_midnight_cache: dict[str, int],
) -> int | None:
    if not time_part or time_part == OMIT_VALUE:
        return None
    date_use = date_part
    if not date_use or date_use == OMIT_VALUE:
        date_use = _header_date_only(header_date)
    if not date_use:
        return None
    tod = _time_of_day_ms(time_part)
    if tod is not None and date_use and len(date_use) == 10 and date_use[4] == "-":
        midnight = date_midnight_cache.get(date_use)
        if midnight is None:
            midnight = _midnight_utc_ms(date_use)
            if midnight is not None:
                date_midnight_cache[date_use] = midnight
        if midnight is not None:
            return midnight + tod
    return _w3c_time_to_ms(date_part, time_part, header_date)


def _document_id_fast(id_prefix: bytes, offset: int) -> str:
    return hashlib.sha256(id_prefix + str(offset).encode("ascii")).hexdigest()


@lru_cache(maxsize=2048)
def _activity_for_method_cached(method: str) -> tuple[int, str | None]:
    return _activity_for_method(method)


def _parse_ipv6_zone(ip_raw: str) -> tuple[str | None, str | None]:
    if "%" not in ip_raw:
        return ip_raw or None, None
    ip_part, zone = ip_raw.split("%", 1)
    return (ip_part or None), (zone or None)


def _split_domain_user(value: str) -> tuple[str | None, str | None]:
    if not value or value == OMIT_VALUE:
        return None, None
    if "\\" in value:
        domain, name = value.split("\\", 1)
        return (name or None), (domain or None)
    if "/" in value:
        domain, name = value.split("/", 1)
        return (name or None), (domain or None)
    if "@" in value:
        name, domain = value.split("@", 1)
        return (name or None), (domain or None)
    return value, None


def _header_date_only(header_date: str | None) -> str | None:
    if not header_date:
        return None
    token = header_date.strip().split()
    return token[0] if token else None


def _w3c_time_to_ms(date_part: str | None, time_part: str, header_date: str | None) -> int | None:
    if not time_part or time_part == OMIT_VALUE:
        return None
    if date_part and date_part != OMIT_VALUE:
        date_use = date_part
    else:
        date_use = _header_date_only(header_date)
    if not date_use:
        return None
    text = f"{date_use} {time_part}"
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            continue
    return None


def _activity_for_method(method: str) -> tuple[int, str | None]:
    upper = (method or "").strip().upper()
    if not upper or upper == OMIT_VALUE:
        return 99, None
    activity_id = _METHOD_TO_ACTIVITY_ID.get(upper)
    if activity_id is None:
        return 99, upper
    return activity_id, None


def _decode_user_agent_plus(value: str) -> tuple[str | None, str | None]:
    if not value or value == OMIT_VALUE:
        return None, None
    decoded = value.replace("+", " ")
    return decoded, value


def _parse_int_field(value: str | None) -> int | None:
    if value is None or value == "" or value == OMIT_VALUE:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _site_id_from_sitename(sitename: str | None) -> int | None:
    if not sitename:
        return None
    lower = sitename.lower()
    needle = "w3svc"
    pos = lower.find(needle)
    if pos < 0:
        return None
    start = pos + len(needle)
    digits: list[str] = []
    for ch in sitename[start:]:
        if ch.isdigit():
            digits.append(ch)
        else:
            break
    if not digits:
        return None
    try:
        return int("".join(digits))
    except ValueError:
        return None


def _log_session_uid(file_identity: str, block_index: int) -> str:
    payload = f"{file_identity}|{block_index}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def _file_identity(path: Path) -> str:
    return str(path.resolve())


def records_from_path(
    path: str | Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
) -> IisParseResult:
    return parse_iis_file(Path(path), system_name=system_name, case_name=case_name)


def parse_iis_file(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    retain_records: bool = True,
) -> IisParseResult:
    """Dispatch IIS family formats (W3C, HTTPERR, IIS native, NCSA, .ibl)."""
    from processor.parsers.iis.iis_alt_formats import (
        parse_httperr_file,
        parse_iis_native_file,
        parse_ncsa_file,
        sniff_log_format,
        unsupported_ibl_result,
    )

    fmt = sniff_log_format(input_path)
    if fmt == "ibl":
        return unsupported_ibl_result()
    if fmt == "httperr":
        return parse_httperr_file(
            input_path,
            system_name=system_name,
            case_name=case_name,
            retain_records=retain_records,
        )
    if fmt == "iis":
        return parse_iis_native_file(
            input_path,
            system_name=system_name,
            case_name=case_name,
            retain_records=retain_records,
        )
    if fmt == "ncsa":
        return parse_ncsa_file(
            input_path,
            system_name=system_name,
            case_name=case_name,
            retain_records=retain_records,
        )
    # Default: W3C Extended (signature, u_ex* names, or unknown → try W3C).
    return parse_w3c_file(
        input_path,
        system_name=system_name,
        case_name=case_name,
        retain_records=retain_records,
    )


def iter_iis_records(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState | None = None,
) -> Iterator[dict[str, Any]]:
    """Stream OCSF dicts from IIS family formats (W3C, HTTPERR, IIS native, NCSA)."""
    from processor.parsers.iis.iis_alt_formats import (
        iter_httperr_records,
        iter_iis_native_records,
        iter_ncsa_records,
        sniff_log_format,
    )

    stream_state = state if state is not None else IisStreamState()
    fmt = sniff_log_format(input_path)
    if fmt == "ibl":
        stream_state.unsupported_reason = "unsupported format"
        stream_state.success = True
        return
    if fmt == "httperr":
        yield from iter_httperr_records(
            input_path,
            system_name=system_name,
            case_name=case_name,
            state=stream_state,
        )
        return
    if fmt == "iis":
        yield from iter_iis_native_records(
            input_path,
            system_name=system_name,
            case_name=case_name,
            state=stream_state,
        )
        return
    if fmt == "ncsa":
        yield from iter_ncsa_records(
            input_path,
            system_name=system_name,
            case_name=case_name,
            state=stream_state,
        )
        return
    yield from iter_w3c_records(
        input_path,
        system_name=system_name,
        case_name=case_name,
        state=stream_state,
    )


def iter_w3c_records(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield one freshly allocated OCSF record dict per valid W3C line."""
    stream_state = state if state is not None else IisStreamState()
    return _iter_w3c_records_impl(
        input_path,
        system_name=system_name,
        case_name=case_name,
        state=stream_state,
        reuse_doc_buffers=False,
    )


def _iter_w3c_records_impl(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    state: IisStreamState,
    reuse_doc_buffers: bool = False,
) -> Iterator[dict[str, Any]]:
    counters = state.counters
    if not input_path.is_file():
        state.success = False
        state.warnings.append("missing_file")
        return

    from processor.parsers.iis.iis_routing import (
        fields_line_is_ftp_smtp,
        path_suggests_ftp_smtp_log,
    )

    file_identity = _file_identity(input_path)
    software_version = ""
    software_product = "Internet Information Services"
    header_date: str | None = None
    schema: _W3cSchema | None = None
    block_index = -1
    log_session = ""
    log_format = "W3C"
    line_no_counter = 0
    log_file_name = input_path.name
    ftp_detected = path_suggests_ftp_smtp_log(str(input_path))
    date_midnight_cache: dict[str, int] = {}
    doc_id_prefix = f"{case_name}|{system_name}|{file_identity}|".encode("utf-8")
    next_offset = [0]
    omit = OMIT_VALUE
    values_slot: list[list[str] | None] = [None]

    def field_at(index: int) -> str | None:
        values = values_slot[0]
        assert values is not None
        if index < 0:
            return None
        val = values[index]
        if not val or val == omit:
            return None
        return val

    reuse_doc_buffers = bool(reuse_doc_buffers)
    buf_http_request: dict[str, Any] = {}
    buf_url: dict[str, Any] = {}
    buf_http_response: dict[str, Any] = {}
    buf_iis: dict[str, Any] = {}
    buf_dst: dict[str, Any] = {}
    buf_src: dict[str, Any] = {}
    buf_metadata: dict[str, Any] = {}
    buf_product: dict[str, Any] = {
        "name": software_product,
        "vendor_name": "Microsoft",
    }
    buf_unmapped: dict[str, Any] = {"record_kind": "access"}
    buf_device: dict[str, Any] = {"name": system_name, "type_id": 0}
    buf_doc: dict[str, Any] = {}
    buf_actor_user: dict[str, Any] = {}
    buf_actor: dict[str, Any] = {"user": buf_actor_user}
    buf_cookie_hdr: list[dict[str, str]] = [{"name": "Cookie", "value": ""}]
    buf_custom: dict[str, str] = {}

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
                    if fields_line_is_ftp_smtp(fields_body):
                        ftp_detected = True
                    field_names = split_fields(fields_body)
                    schema = _W3cSchema.from_field_names(field_names)
                    block_index += 1
                    counters.header_blocks += 1
                    log_session = _log_session_uid(file_identity, block_index)
                continue

            if ftp_detected:
                continue

            if schema is None:
                counters.lines_skipped_field_mismatch += 1
                continue

            values = _values_from_data_line(line)
            if len(values) != schema.field_count:
                counters.lines_skipped_field_mismatch += 1
                continue
            values_slot[0] = values

            date_from_header = False
            date_val = field_at(schema.i_date)
            if date_val is None:
                date_for_time = None
                date_from_header = bool(header_date)
                date_val = _header_date_only(header_date) or header_date
            else:
                date_for_time = date_val

            time_part = field_at(schema.i_time) or ""
            time_ms = _w3c_time_to_ms_fast(
                date_for_time,
                time_part,
                header_date,
                date_midnight_cache,
            )
            if time_ms is None:
                counters.lines_skipped_bad_time += 1
                continue

            method = field_at(schema.i_method) or ""
            activity_id, activity_name = _activity_for_method_cached(method)
            type_uid = HTTP_CLASS_UID * 100 + activity_id

            taken_ms = _parse_int_fast(field_at(schema.i_taken))
            start_time = time_ms - taken_ms if taken_ms is not None else None

            status_code = field_at(schema.i_status)
            status_int = _parse_int_fast(status_code)
            status_id = 1 if status_int is not None and status_int < 400 else 2

            stem = field_at(schema.i_stem)
            query = field_at(schema.i_query)

            c_ip_raw = field_at(schema.i_c_ip)
            c_ip, c_zone = _parse_ipv6_zone(c_ip_raw) if c_ip_raw else (None, None)
            s_ip = field_at(schema.i_s_ip)
            s_port = _parse_int_fast(field_at(schema.i_s_port))

            username_raw = field_at(schema.i_user)
            user_name, user_domain = _split_domain_user(username_raw or "")

            ua_decoded, ua_raw = _decode_user_agent_plus(field_at(schema.i_ua) or "")
            referer = field_at(schema.i_ref)
            cookie = field_at(schema.i_cookie)
            cs_host = field_at(schema.i_host)
            cs_version = field_at(schema.i_version)

            if reuse_doc_buffers:
                http_request = buf_http_request
                url_obj = buf_url
                http_response = buf_http_response
                iis_unmapped = buf_iis
                dst_endpoint = buf_dst
                src_endpoint = buf_src
                doc = buf_doc
                http_request.clear()
                url_obj.clear()
                http_response.clear()
                iis_unmapped.clear()
                dst_endpoint.clear()
                src_endpoint.clear()
                doc.clear()
                buf_actor_user.clear()
                buf_custom.clear()
            else:
                http_request = {}
                url_obj = {}
                http_response = {}
                iis_unmapped = {
                    "log_session_uid": log_session,
                    "log_file": log_file_name,
                    "line_no": 0,
                }
                dst_endpoint = {}
                src_endpoint = {}
                doc = {}

            iis_unmapped["log_session_uid"] = log_session
            iis_unmapped["log_file"] = log_file_name
            iis_unmapped["line_no"] = line_no_counter

            if stem is not None:
                url_obj["path"] = stem
            if query is not None:
                url_obj["query_string"] = query
            if cs_host:
                url_obj["hostname"] = cs_host
            if url_obj:
                http_request["url"] = url_obj
            if method and method != omit:
                http_request["http_method"] = method
            if ua_decoded:
                http_request["user_agent"] = ua_decoded
            if referer:
                http_request["referrer"] = referer
            if cs_version:
                http_request["version"] = cs_version
            cs_bytes = _parse_int_fast(field_at(schema.i_cs_bytes))
            if cs_bytes is not None:
                http_request["length"] = cs_bytes
            if cookie:
                if reuse_doc_buffers:
                    buf_cookie_hdr[0]["value"] = cookie
                    http_request["http_headers"] = buf_cookie_hdr
                else:
                    http_request["http_headers"] = [{"name": "Cookie", "value": cookie}]

            if status_int is not None:
                http_response["code"] = status_int
            sc_bytes = _parse_int_fast(field_at(schema.i_sc_bytes))
            if sc_bytes is not None:
                http_response["length"] = sc_bytes
            if taken_ms is not None:
                http_response["latency"] = taken_ms

            if date_from_header:
                iis_unmapped["date_from_header"] = True
            if ua_raw:
                iis_unmapped["user_agent_raw"] = ua_raw
            if cookie:
                iis_unmapped["cs_cookie"] = cookie
            if c_zone:
                iis_unmapped["c_ip_zone"] = c_zone
            sub = field_at(schema.i_sub)
            if sub:
                iis_unmapped["sc_substatus"] = sub
            win32 = field_at(schema.i_win32)
            if win32:
                iis_unmapped["sc_win32_status"] = win32
            sitename = field_at(schema.i_sitename)
            if sitename:
                site_id = _site_id_from_sitename(sitename)
                if site_id is not None:
                    iis_unmapped["site_id"] = site_id
            computer = field_at(schema.i_computer)
            device_hostname = computer if computer else system_name

            xff_value: str | None = None
            custom = buf_custom if reuse_doc_buffers else {}
            for idx, name in zip(schema.custom_indices, schema.custom_names):
                val = values[idx]
                if not val or val == omit:
                    continue
                key_lower = name.lower()
                if "forwarded-for" in key_lower or key_lower.endswith("x-forwarded-for"):
                    xff_value = val
                else:
                    custom[name] = val
            if xff_value:
                http_request["x_forwarded_for"] = xff_value
            if custom:
                iis_unmapped["custom"] = dict(custom) if reuse_doc_buffers else custom
            elif reuse_doc_buffers and "custom" in iis_unmapped:
                del iis_unmapped["custom"]
            if truncated_line:
                iis_unmapped["line_truncated"] = True
            if encoding_fallback:
                iis_unmapped["encoding_fallback"] = True

            if s_ip:
                dst_endpoint["ip"] = s_ip
            if s_port is not None:
                dst_endpoint["port"] = s_port
            if sitename:
                dst_endpoint["svc_name"] = sitename

            if c_ip:
                src_endpoint["ip"] = c_ip

            if reuse_doc_buffers:
                buf_product["version"] = software_version or None
                buf_metadata.clear()
                buf_metadata.update(
                    {
                        "version": OCSF_VERSION,
                        "original_time": f"{date_val} {time_part}".strip(),
                        "product": buf_product,
                        "log_name": log_file_name,
                        "log_format": log_format,
                    }
                )
                buf_unmapped["iis"] = iis_unmapped
                buf_device["hostname"] = device_hostname
                doc.update(
                    {
                        "class_uid": HTTP_CLASS_UID,
                        "type_uid": type_uid,
                        "activity_id": activity_id,
                        "category_uid": HTTP_CATEGORY_UID,
                        "severity_id": SEVERITY_INFO,
                        "time": time_ms,
                        "end_time": time_ms,
                        "status_code": str(status_code)
                        if status_code and status_code != omit
                        else None,
                        "status_id": status_id,
                        "raw_data": line,
                        "metadata": buf_metadata,
                        "unmapped": buf_unmapped,
                        "device": buf_device,
                    }
                )
            else:
                doc.update(
                    {
                        "class_uid": HTTP_CLASS_UID,
                        "type_uid": type_uid,
                        "activity_id": activity_id,
                        "category_uid": HTTP_CATEGORY_UID,
                        "severity_id": SEVERITY_INFO,
                        "time": time_ms,
                        "end_time": time_ms,
                        "status_code": str(status_code)
                        if status_code and status_code != omit
                        else None,
                        "status_id": status_id,
                        "raw_data": line,
                        "metadata": {
                            "version": OCSF_VERSION,
                            "original_time": f"{date_val} {time_part}".strip(),
                            "product": {
                                "name": software_product,
                                "vendor_name": "Microsoft",
                                "version": software_version or None,
                            },
                            "log_name": log_file_name,
                            "log_format": log_format,
                        },
                        "unmapped": {"record_kind": "access", "iis": iis_unmapped},
                        "device": {
                            "hostname": device_hostname,
                            "name": system_name,
                            "type_id": 0,
                        },
                    }
                )
            if activity_name:
                doc["activity_name"] = activity_name
            if start_time is not None:
                doc["start_time"] = start_time
            if http_request:
                doc["http_request"] = http_request
            if http_response:
                doc["http_response"] = http_response
            if src_endpoint:
                doc["src_endpoint"] = src_endpoint
            if dst_endpoint:
                doc["dst_endpoint"] = dst_endpoint
            if user_name:
                if reuse_doc_buffers:
                    buf_actor_user["name"] = user_name
                    if user_domain:
                        buf_actor_user["domain"] = user_domain
                    elif "domain" in buf_actor_user:
                        del buf_actor_user["domain"]
                    doc["actor"] = buf_actor
                else:
                    doc["actor"] = {"user": {"name": user_name}}
                    if user_domain:
                        doc["actor"]["user"]["domain"] = user_domain
            elif reuse_doc_buffers and "actor" in doc:
                del doc["actor"]

            doc_id = _document_id_fast(doc_id_prefix, offset)
            doc["_document_id"] = doc_id
            counters.records_emitted += 1
            if not ftp_detected:
                yield doc

    if ftp_detected:
        state.unsupported_reason = "unsupported IIS FTP/SMTP W3C log"
        state.success = True


def parse_w3c_file(
    input_path: Path,
    *,
    system_name: str = "unknown",
    case_name: str = "unknown",
    retain_records: bool = True,
) -> IisParseResult:
    state = IisStreamState()
    if retain_records:
        records = list(
            _iter_w3c_records_impl(
                input_path,
                system_name=system_name,
                case_name=case_name,
                state=state,
                reuse_doc_buffers=False,
            )
        )
    else:
        for _ in _iter_w3c_records_impl(
            input_path,
            system_name=system_name,
            case_name=case_name,
            state=state,
            reuse_doc_buffers=True,
        ):
            pass
        records = []

    if state.unsupported_reason:
        return IisParseResult(
            records=[],
            counters=state.counters,
            unsupported_reason=state.unsupported_reason,
            success=state.success,
            warnings=state.warnings,
        )

    return IisParseResult(
        records=records,
        counters=state.counters,
        success=state.success,
        warnings=state.warnings,
    )


def iter_jsonl(records: Iterable[dict[str, Any]]) -> Iterator[str]:
    for record in records:
        payload = {k: v for k, v in record.items() if k != "_document_id"}
        doc_id = record.get("_document_id")
        if doc_id:
            payload["_id"] = doc_id
        yield json.dumps(payload, ensure_ascii=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse IIS W3C logs to OCSF JSONL")
    parser.add_argument("-f", "--file", required=True, type=Path)
    parser.add_argument("-o", "--output", required=True, type=Path)
    parser.add_argument("--ocsf", action="store_true")
    parser.add_argument("--system-name", default="unknown")
    parser.add_argument("--case-name", default="unknown")
    args = parser.parse_args(argv)
    if not args.ocsf:
        parser.error("--ocsf is required")
    result = parse_iis_file(
        args.file,
        system_name=args.system_name,
        case_name=args.case_name,
    )
    if result.unsupported_reason:
        print(result.unsupported_reason, file=sys.stderr)
        args.output.write_text("", encoding="utf-8")
        return 0
    lines = list(iter_jsonl(result.records))
    args.output.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())