"""
Convert Windows EVTX (fe-evtx JSONL) events to OCSF.

Dispatch is by (channel, event_id). Known login/RDP pairs get specific OCSF mapping;
all other events get a generic OCSF envelope with full raw event in evtx_raw.

Every record gets metadata.* fields from Event.System (event_code, log_name, log_source, …)
and unmapped.evtx_system, aligned with Sigma OCSF naming — see ../ocsf.py (FieldMappingTransformation).

References:
- JPCERT/CC lateral movement: https://www.jpcert.or.jp/english/pub/sr/20170612ac-ir_research_en.pdf (Section 3.5.1 RDP)
- FRSecure RDP connection event logs: https://frsecure.com/blog/rdp-connection-event-logs/
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from ..document_id import hashed_document_id
from ..ocsf_field_mappings import (
    EVTX_INDEX_MAPPING_VERSION,
    OCSF_CLASS_UID_AUTHENTICATION,
    OCSF_CLASS_UID_DETECTION_FINDING,
    OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
    OCSF_CLASS_UID_NETWORK_ACTIVITY,
    OCSF_CLASS_UID_PROCESS_ACTIVITY,
    OCSF_CLASS_UID_RDP_ACTIVITY,
    OCSF_CLASS_UID_SCRIPT_ACTIVITY,
    OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY,
    SIGMA_SECURITY_EVENTDATA_TO_OCSF,
)

# Import from processor for username normalization (strip .local, lowercase domain)
try:
    from ...user_artifacts import normalize_username_canonical, is_likely_username
except ImportError:
    from processor.user_artifacts import normalize_username_canonical, is_likely_username  # type: ignore

logger = logging.getLogger(__name__)

_LOCALHOST_IP_VALUES = frozenset(("-", "", "N/A", "::1", "127.0.0.1", "localhost"))

# Windows SID shape; placeholders (e.g. S-1-0-0) MUST NOT become actor.user.uid (REQ-ID-018).
_SID_PATTERN = re.compile(r"^S-\d+(-\d+)+$", re.IGNORECASE)
_PLACEHOLDER_SIDS = frozenset(
    {
        "s-1-0-0",
        "s-1-0-0-0",
        "s-1-1-0",  # Everyone — not an account SID for Identity merge
    }
)

# Security 4627 / 4672 EventData.Data[] layouts (Microsoft published field order).
NAMES_4627_DATA_ORDER: tuple[str, ...] = (
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "GroupMembership",
)
NAMES_4672_DATA_ORDER: tuple[str, ...] = (
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "PrivilegeList",
)


def _format_ip_for_ocsf(addr: ipaddress._BaseAddress) -> str:
    """Stable string form for OCSF / ES (IPv4-mapped IPv6 uses lowercase hex pairs)."""
    if isinstance(addr, ipaddress.IPv4Address):
        return str(addr)
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            o = mapped.packed
            hi = int.from_bytes(o[0:2], "big")
            lo = int.from_bytes(o[2:4], "big")
            return f"::ffff:{hi:x}:{lo:x}"
    return str(addr)


def _normalize_endpoint_ip(value: Optional[str]) -> Optional[str]:
    """Return a canonical IP string suitable for Elasticsearch ip mapping, or None."""
    if value is None:
        return None
    candidate = str(value).strip()
    if candidate.lower() in _LOCALHOST_IP_VALUES:
        return None
    try:
        return _format_ip_for_ocsf(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _normalize_trustworthy_sid(value: Any) -> Optional[str]:
    """Return a Windows account SID suitable for actor.user.uid, or None."""
    if value is None:
        return None
    s = str(value).strip()
    if not s or s == "-":
        return None
    if not _SID_PATTERN.match(s):
        return None
    if s.lower() in _PLACEHOLDER_SIDS:
        return None
    return s


def _split_windows_multiline_list(raw: Any) -> List[str]:
    """Split PrivilegeList / GroupMembership style multi-value EventData fields."""
    if raw is None:
        return []
    if isinstance(raw, list):
        parts = [str(x).strip() for x in raw]
    else:
        parts = [p.strip() for p in re.split(r"[\r\n]+", str(raw))]
    out: List[str] = []
    for p in parts:
        if not p or p == "-":
            continue
        # GroupMembership may be space-separated SIDs on one line
        if _SID_PATTERN.match(p):
            out.append(p)
            continue
        if " " in p and all(_SID_PATTERN.match(tok) for tok in p.split() if tok):
            out.extend(tok for tok in p.split() if tok)
            continue
        out.append(p)
    return out


def _user_sid_from_data(data: Dict[str, Any], *, prefer_target: bool = True) -> Optional[str]:
    """Prefer TargetUserSid/TargetSid for auth events; SubjectUserSid for subject-centric."""
    if prefer_target:
        keys = ("TargetUserSid", "TargetSid", "SubjectUserSid", "UserSid")
    else:
        keys = ("SubjectUserSid", "TargetUserSid", "TargetSid", "UserSid")
    for key in keys:
        sid = _normalize_trustworthy_sid(_event_data_get(data, key))
        if sid:
            return sid
    return None


def _session_fields_from_data(
    data: Dict[str, Any],
    *,
    prefer_target_logon: bool = True,
) -> Dict[str, Any]:
    """First-class LogonId / linked LogonId / TS SessionID for Identity (REQ-ID-022)."""
    out: Dict[str, Any] = {}
    if prefer_target_logon:
        logon_id = _event_data_get(data, "TargetLogonId") or _event_data_get(
            data, "SubjectLogonId"
        )
    else:
        logon_id = _event_data_get(data, "SubjectLogonId") or _event_data_get(
            data, "TargetLogonId"
        )
    if logon_id is not None:
        lid = str(logon_id).strip()
        if lid and lid != "-":
            out["logon_id"] = lid
    linked = _event_data_get(data, "TargetLinkedLogonId")
    if linked is not None:
        llid = str(linked).strip()
        if llid and llid not in ("-", "0x0", "0"):
            out["linked_logon_id"] = llid
    session_id = _event_data_get(data, "SessionID", "SessionId")
    if session_id is not None:
        sid = str(session_id).strip()
        if sid and sid != "-":
            out["ts_session_id"] = sid
    return out


def _attach_identity_session_fields(
    unmapped_extra: Dict[str, Any],
    data: Dict[str, Any],
    *,
    prefer_target_sid: bool = True,
    prefer_target_logon: bool = True,
) -> Optional[str]:
    """Merge session fields into unmapped_extra; return actor SID when trustworthy."""
    unmapped_extra.update(
        _session_fields_from_data(data, prefer_target_logon=prefer_target_logon)
    )
    return _user_sid_from_data(data, prefer_target=prefer_target_sid)


# OCSF 1.7.0 category / activity constants (class UIDs imported from ocsf_field_mappings)
OCSF_CLASS_UID_FILE_ACTIVITY = 1001
OCSF_CLASS_UID_DNS_ACTIVITY = 4003
OCSF_CLASS_UID_WIN_REGISTRY = 201001

OCSF_CATEGORY_UID_SYSTEM_ACTIVITY = 1
OCSF_CATEGORY_UID_FINDINGS = 2
OCSF_CATEGORY_UID_IAM = 3
OCSF_CATEGORY_UID_NETWORK = 4
OCSF_CATEGORY_UID_APPLICATION = 6
OCSF_CATEGORY_UID_OTHER = 0
OCSF_ACTIVITY_ID_LOGON = 1
OCSF_ACTIVITY_ID_LOGOFF = 2
OCSF_ACTIVITY_ID_LAUNCH = 1
OCSF_ACTIVITY_ID_TERMINATE = 2
OCSF_ACTIVITY_ID_INJECT = 4
OCSF_ACTIVITY_ID_CREATE = 1
OCSF_ACTIVITY_ID_UPDATE = 2
OCSF_ACTIVITY_ID_DELETE = 4
OCSF_ACTIVITY_ID_RENAME = 5
OCSF_ACTIVITY_ID_MODIFY = 3
OCSF_ACTIVITY_ID_OPEN = 1
OCSF_ACTIVITY_ID_QUERY = 1
OCSF_ACTIVITY_ID_OTHER = 99
OCSF_TYPE_UID_AUTH_LOGON = OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_LOGON
OCSF_TYPE_UID_AUTH_LOGOFF = OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_LOGOFF
OCSF_TYPE_UID_AUTH_OTHER = OCSF_CLASS_UID_AUTHENTICATION * 100 + OCSF_ACTIVITY_ID_OTHER
OCSF_TYPE_UID_RDP_CONNECT = OCSF_CLASS_UID_RDP_ACTIVITY * 100 + 1  # 400501
OCSF_TYPE_UID_RDP_OTHER = OCSF_CLASS_UID_RDP_ACTIVITY * 100 + 99   # 400599
# Event Log Activity 1008: type Other for generic/unknown EVTX
OCSF_TYPE_UID_EVENT_LOG_OTHER = OCSF_CLASS_UID_EVENT_LOG_ACTIVITY * 100 + 99   # 100899
OCSF_TYPE_UID_WIN_SVC_CREATE = OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY * 100 + 1  # 20100401
OCSF_TYPE_UID_PROCESS_LAUNCH = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH  # 100701
OCSF_TYPE_UID_PROCESS_TERMINATE = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_TERMINATE  # 100702
OCSF_TYPE_UID_PROCESS_INJECT = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_INJECT  # 100704
OCSF_TYPE_UID_PROCESS_OTHER = OCSF_CLASS_UID_PROCESS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OTHER  # 100799
OCSF_TYPE_UID_FILE_CREATE = OCSF_CLASS_UID_FILE_ACTIVITY * 100 + OCSF_ACTIVITY_ID_CREATE  # 100101
OCSF_TYPE_UID_FILE_UPDATE = OCSF_CLASS_UID_FILE_ACTIVITY * 100 + OCSF_ACTIVITY_ID_MODIFY  # 100103
OCSF_TYPE_UID_FILE_DELETE = OCSF_CLASS_UID_FILE_ACTIVITY * 100 + OCSF_ACTIVITY_ID_DELETE  # 100104
OCSF_TYPE_UID_SCRIPT_EXECUTE = OCSF_CLASS_UID_SCRIPT_ACTIVITY * 100 + OCSF_ACTIVITY_ID_LAUNCH  # 100901
OCSF_TYPE_UID_SCRIPT_OTHER = OCSF_CLASS_UID_SCRIPT_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OTHER  # 100999
OCSF_TYPE_UID_DETECTION_CREATE = OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_CREATE  # 200401
OCSF_TYPE_UID_DETECTION_UPDATE = OCSF_CLASS_UID_DETECTION_FINDING * 100 + OCSF_ACTIVITY_ID_UPDATE  # 200402
OCSF_TYPE_UID_NETWORK_OPEN = OCSF_CLASS_UID_NETWORK_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OPEN  # 400101
OCSF_TYPE_UID_NETWORK_OTHER = OCSF_CLASS_UID_NETWORK_ACTIVITY * 100 + OCSF_ACTIVITY_ID_OTHER  # 400199
OCSF_TYPE_UID_DNS_QUERY = OCSF_CLASS_UID_DNS_ACTIVITY * 100 + OCSF_ACTIVITY_ID_QUERY  # 400301
OCSF_SEVERITY_ID_INFORMATIONAL = 1
OCSF_SEVERITY_ID_LOW = 2
OCSF_SEVERITY_ID_MEDIUM = 3
OCSF_SEVERITY_ID_HIGH = 4
OCSF_SEVERITY_ID_CRITICAL = 5
OCSF_DISPOSITION_ID_SUCCESS = 1
OCSF_DISPOSITION_ID_FAILURE = 2

# Logon types: 10 = RemoteInteractive (RDP), 7 = Unlock (RDP reconnect per FRSecure)
LOGON_TYPE_RDP_NEW = 10
LOGON_TYPE_RDP_RECONNECT = 7

# Security 4624: EventData.Data[] index → name. Align with Microsoft documented order for
# auditing event 4624 (newer builds append fields). Keyed EventData bypasses this list.
# See event_dossiers/4624/README.md.
NAMES_4624_DATA_ORDER: tuple[str, ...] = (
    "SubjectUserSid",
    "SubjectUserName",
    "SubjectDomainName",
    "SubjectLogonId",
    "TargetUserSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetLogonId",
    "LogonType",
    "LogonProcessName",
    "AuthenticationPackageName",
    "WorkstationName",
    "LogonGuid",
    "TransmittedServices",
    "LmPackageName",
    "KeyLength",
    "ProcessId",
    "ProcessName",
    "IpAddress",
    "IpPort",
    "ImpersonationLevel",
    "RestrictedAdminMode",
    "TargetOutboundUserName",
    "TargetOutboundDomainName",
    "VirtualAccount",
    "TargetLinkedLogonId",
    "ElevatedToken",
)

# 4625: same core as 4624, then failure fields (see Microsoft event 4625).
NAMES_4625_DATA_ORDER: tuple[str, ...] = NAMES_4624_DATA_ORDER + (
    "Status",
    "FailureReason",
    "SubStatus",
)

_NAMES_TS_SESSION: tuple[str, ...] = (
    "User",
    "Source Network Address",
    "SourceAddress",
    "SessionName",
    "SessionID",
    "Reason",
)

# Channel normalization: lowercase for lookup
def _normalize_channel(ch: Optional[str]) -> str:
    if not ch or not isinstance(ch, str):
        return ""
    return ch.strip().lower()


# Normalized channel keys
_SECURITY = _normalize_channel("Security")
_SYSTEM = _normalize_channel("System")


def _sigma_skip_value(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, str) and val.strip() in ("", "-", "N/A"):
        return True
    return False


def _set_doc_path(doc: Dict[str, Any], path: str, value: Any) -> None:
    """Set nested OCSF path (e.g. src_endpoint.ip, unmapped.SourceName, metadata.event_code)."""
    parts = path.split(".")
    cur: Any = doc
    for i, p in enumerate(parts):
        if i == len(parts) - 1:
            if not isinstance(cur, dict):
                return
            cur[p] = value
            return
        nxt = cur.get(p)
        if nxt is None or not isinstance(nxt, dict):
            cur[p] = {}
        cur = cur[p]


def _merge_sigma_security_eventdata(event: Dict[str, Any], doc: Dict[str, Any]) -> None:
    """
    Apply Sigma OCSF EventData mappings for Windows Security channel only.
    Complements dedicated converters; does not remove unmapped.evtx_event_data.
    """
    if _channel(event) != _SECURITY:
        return
    data = _event_data(event)
    if not data:
        return
    meta = doc.get("metadata") or {}
    for evtx_key, ocsf_path in SIGMA_SECURITY_EVENTDATA_TO_OCSF.items():
        val = _event_data_get(data, evtx_key)
        if _sigma_skip_value(val):
            continue
        if evtx_key == "EventID" and meta.get("event_code") is not None:
            continue
        if ocsf_path == "metadata.log_provider":
            existing = (doc.get("metadata") or {}).get("log_provider")
            if existing and existing != "Windows":
                continue
        out_val: Any = val
        if ocsf_path == "metadata.event_code":
            out_val = str(val)
        elif ocsf_path == "metadata.log_provider":
            out_val = str(val).strip()
        elif ocsf_path == "src_endpoint.ip":
            normalized_ip = _normalize_endpoint_ip(str(val))
            if not normalized_ip:
                continue
            out_val = normalized_ip
        elif ocsf_path == "logon_type_id":
            try:
                out_val = int(val) if not isinstance(val, bool) else val
            except (TypeError, ValueError):
                out_val = val
        elif ocsf_path == "actor.user.uid":
            sid = _normalize_trustworthy_sid(val)
            if not sid:
                continue
            out_val = sid
        elif ocsf_path == "user.uid":
            sid = _normalize_trustworthy_sid(val)
            if not sid:
                continue
            out_val = sid
        elif ocsf_path == "process.pid":
            pid = _parse_optional_pid(val)
            if pid is None:
                continue
            out_val = pid
        elif ocsf_path == "process.file.path":
            # Fill process.name / file.path via path helper without wiping existing process.
            path_str = str(val).strip()
            if not path_str or path_str == "-":
                continue
            proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
            proc = dict(proc) if proc else {}
            proc.update(_process_fields_from_path(path_str))
            doc["process"] = proc
            continue
        elif evtx_key in ("IpPort", "DestPort", "SourcePort"):
            try:
                out_val = int(str(val).strip())
            except (TypeError, ValueError):
                out_val = val
        _set_doc_path(doc, ocsf_path, out_val)


def _system_time_raw(event: Dict[str, Any]) -> Any:
    """Raw SystemTime value from Event.System, or None when absent."""
    ev = event.get("Event") or event
    system = ev.get("System") or {}
    time_attrs = system.get("TimeCreated_attributes") or system.get("TimeCreated") or {}
    if not isinstance(time_attrs, dict):
        return None
    system_time = time_attrs.get("SystemTime")
    if system_time is None:
        inner = time_attrs.get("#attributes")
        if isinstance(inner, dict):
            system_time = inner.get("SystemTime")
    return system_time


def _evtx_time_status(event: Dict[str, Any], time_ms: Optional[int]) -> str:
    """Return ok, missing, or invalid for unmapped.time_status."""
    if time_ms is not None:
        return "ok"
    raw = _system_time_raw(event)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return "missing"
    return "invalid"


def _evtx_time_to_unix_ms(event: Dict[str, Any]) -> Optional[int]:
    """Extract event time from Event.System.TimeCreated(_attributes).SystemTime to Unix ms."""
    system_time = _system_time_raw(event)
    if not system_time:
        return None
    if isinstance(system_time, (int, float)):
        if system_time > 1e12:
            return int(system_time)
        return int(system_time * 1000)
    try:
        s = str(system_time).strip().rstrip("Z")
        if "T" in s:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        else:
            dt = datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except (ValueError, TypeError):
        return None


def _event_id(event: Dict[str, Any]) -> Optional[int]:
    """Get EventID from Event.System (handles EventID or EventID_attributes.Value)."""
    ev = event.get("Event") or event
    system = ev.get("System") or {}
    eid = system.get("EventID")
    if isinstance(eid, int):
        return eid
    if isinstance(eid, dict) and "Value" in eid:
        try:
            return int(eid["Value"])
        except (TypeError, ValueError):
            pass
    return None


def _channel(event: Dict[str, Any]) -> str:
    """Get normalized channel from Event.System.Channel."""
    ev = event.get("Event") or event
    system = ev.get("System") or {}
    return _normalize_channel(system.get("Channel"))


def _computer(event: Dict[str, Any]) -> str:
    """Get computer name from Event.System.Computer."""
    ev = event.get("Event") or event
    system = ev.get("System") or {}
    return (system.get("Computer") or "").strip() or "unknown"


def _evtx_metadata_from_system(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    OCSF metadata fields derivable from Event.System on every EVTX record.

    Aligns with Sigma OCSF pipeline conventions (metadata.event_code as string,
    log_name, log_provider) — see parsers/ocsf.py FieldMappingTransformation targets.
    """
    ev = event.get("Event") or event
    system = ev.get("System") if isinstance(ev, dict) else None
    if not isinstance(system, dict):
        return {}
    meta: Dict[str, Any] = {}
    eid = _event_id(event)
    if eid is not None:
        meta["event_code"] = str(eid)
    ch = system.get("Channel")
    if ch:
        meta["log_name"] = ch
        meta["log_source"] = f"Microsoft-Windows-EVTX/{ch}"
    prov = system.get("Provider")
    if isinstance(prov, dict):
        attr = prov.get("#attributes") or prov.get("Attributes") or {}
        if isinstance(attr, dict) and attr.get("Name"):
            meta["log_provider"] = attr["Name"]
    erid = system.get("EventRecordID")
    if erid is not None:
        meta["original_event_uid"] = str(erid)
    tc = system.get("TimeCreated_attributes") or system.get("TimeCreated") or {}
    if isinstance(tc, dict):
        st = tc.get("SystemTime")
        if st is None:
            inner = tc.get("#attributes")
            if isinstance(inner, dict):
                st = inner.get("SystemTime")
        if st:
            meta["original_time"] = str(st)
    corr = system.get("Correlation")
    if isinstance(corr, dict):
        ca = corr.get("#attributes") or {}
        if isinstance(ca, dict) and ca.get("ActivityID"):
            meta["correlation_uid"] = ca["ActivityID"]
    meta["log_format"] = "json"
    if not meta.get("log_provider"):
        meta["log_provider"] = "Windows"
    return meta


def _evtx_system_summary(event: Dict[str, Any]) -> Dict[str, Any]:
    """Serializable subset of Event.System for unmapped.evtx_system (fe-evtx shapes vary)."""
    ev = event.get("Event") or event
    system = ev.get("System") if isinstance(ev, dict) else None
    if not isinstance(system, dict):
        return {}
    out: Dict[str, Any] = {}
    ch = system.get("Channel")
    if ch:
        out["channel"] = ch
    comp = system.get("Computer")
    if comp:
        out["computer"] = comp
    eid = system.get("EventID")
    if isinstance(eid, int):
        out["event_id"] = eid
    elif isinstance(eid, dict) and eid.get("Value") is not None:
        try:
            out["event_id"] = int(eid["Value"])
        except (TypeError, ValueError):
            pass
    ver = system.get("Version")
    if ver is not None:
        out["version"] = ver
    for key in ("Level", "Task", "Opcode", "Keywords"):
        val = system.get(key)
        if val is not None:
            out[key.lower()] = val
    prov = system.get("Provider")
    if isinstance(prov, dict):
        attr = prov.get("#attributes") or prov.get("Attributes") or {}
        if isinstance(attr, dict):
            if attr.get("Name"):
                out["provider_name"] = attr["Name"]
            if attr.get("Guid"):
                out["provider_guid"] = attr["Guid"]
    erid = system.get("EventRecordID")
    if erid is not None:
        out["event_record_id"] = erid
    corr = system.get("Correlation")
    if isinstance(corr, dict):
        ca = corr.get("#attributes") or {}
        if isinstance(ca, dict) and ca.get("ActivityID"):
            out["correlation_activity_id"] = ca["ActivityID"]
    exe = system.get("Execution")
    if isinstance(exe, dict):
        ea = exe.get("#attributes") or {}
        if isinstance(ea, dict):
            if ea.get("ProcessID") is not None:
                out["execution_process_id"] = ea["ProcessID"]
            if ea.get("ThreadID") is not None:
                out["execution_thread_id"] = ea["ThreadID"]
    tc = system.get("TimeCreated_attributes") or system.get("TimeCreated") or {}
    if isinstance(tc, dict):
        st = tc.get("SystemTime")
        if st is None:
            inner = tc.get("#attributes")
            if isinstance(inner, dict):
                st = inner.get("SystemTime")
        if st:
            out["system_time"] = st
    return out


def extract_6011_hostname_change(raw_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Extract computer name change from Event ID 6011 (System channel).
    EventData has Data list: [old_name, new_name]. Returns dict with time_ms, old_name, new_name
    or None if not 6011 or channel is not System.
    """
    ev = raw_event.get("Event") or raw_event
    system_node = ev.get("System") or {}
    ev_id = _event_id(raw_event)
    channel = _normalize_channel(system_node.get("Channel"))
    if ev_id != 6011 or channel != _normalize_channel("System"):
        return None
    ed = ev.get("EventData")
    if not isinstance(ed, dict):
        return None
    data = ed.get("Data")
    if not isinstance(data, (list, tuple)) or len(data) < 2:
        return None
    old_name = (data[0] or "").strip()
    new_name = (data[1] or "").strip()
    if not old_name:
        return None
    time_ms = _evtx_time_to_unix_ms(raw_event)
    return {"time_ms": time_ms, "old_name": old_name, "new_name": new_name}


def _data_list_name_order(channel: str, ev_id: int) -> tuple[str, ...]:
    """EventData.Data[] index → field name for known (channel, event_id) pairs."""
    _sec = _normalize_channel("Security")
    _sys = _normalize_channel("System")
    _ts = _normalize_channel("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
    layout: Dict[tuple[str, int], tuple[str, ...]] = {
        (_sec, 4624): NAMES_4624_DATA_ORDER,
        (_sec, 4625): NAMES_4625_DATA_ORDER,
        (_sec, 4627): NAMES_4627_DATA_ORDER,
        (_sec, 4634): ("TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
        (_sec, 4647): ("TargetUserName", "TargetDomainName", "TargetLogonId"),
        (_sec, 4648): ("SubjectUserName", "SubjectDomainName", "TargetUserName", "TargetDomainName"),
        (_sec, 4672): NAMES_4672_DATA_ORDER,
        (_sys, 104): (
            "SubjectUserName",
            "SubjectDomainName",
            "SubjectLogonId",
            "Channel",
        ),
        (_sec, 1102): (
            "SubjectUserSid",
            "SubjectUserName",
            "SubjectDomainName",
            "SubjectLogonId",
        ),
        (_sec, 4798): (
            "SubjectUserSid",
            "SubjectUserName",
            "SubjectDomainName",
            "SubjectLogonId",
            "TargetUserSid",
            "TargetUserName",
            "TargetDomainName",
            "CallerProcessId",
            "CallerProcessName",
        ),
        (_sec, 5379): (
            "SubjectUserSid",
            "SubjectUserName",
            "SubjectDomainName",
            "SubjectLogonId",
            "TargetName",
            "Type",
            "CountOfCredentialsReturned",
            "ReadOperation",
            "ReturnCode",
            "ProcessCreationTime",
            "ClientProcessId",
        ),
        (_sec, 1100): (),
        (_ts, 21): _NAMES_TS_SESSION,
        (_ts, 22): _NAMES_TS_SESSION,
        (_ts, 23): _NAMES_TS_SESSION,
        (_ts, 24): _NAMES_TS_SESSION,
        (_ts, 25): _NAMES_TS_SESSION,
        (_ts, 40): _NAMES_TS_SESSION,
    }
    return layout.get((channel, ev_id), ())


_SECURITY_AUTH_DATA_LAYOUT_IDS = frozenset(
    {4624, 4625, 4627, 4634, 4647, 4648, 4672, 1102, 4798, 5379}
)
_TS_SESSION_DATA_LAYOUT_IDS = frozenset({21, 22, 23, 24, 25, 40})


def _is_known_data_layout_event(channel: str, ev_id: Optional[int]) -> bool:
    if ev_id is None:
        return False
    _sec = _normalize_channel("Security")
    _ts = _normalize_channel(
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    )
    if channel == _sec and ev_id in _SECURITY_AUTH_DATA_LAYOUT_IDS:
        return True
    if channel == _ts and ev_id in _TS_SESSION_DATA_LAYOUT_IDS:
        return True
    return False


def _named_data_item_to_pair(item: Any) -> Optional[tuple[str, Any]]:
    """Extract (Name, value) from a Data[] element that carries a Name attribute."""
    if not isinstance(item, dict):
        return None
    attrs = item.get("#attributes") or item.get("Attributes") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    name = item.get("Name") or item.get("name") or attrs.get("Name") or attrs.get("name")
    if not name or not isinstance(name, str):
        return None
    if "#text" in item:
        val: Any = item["#text"]
    elif "Value" in item:
        val = item["Value"]
    elif "value" in item:
        val = item["value"]
    else:
        skip = {"Name", "name", "#attributes", "Attributes"}
        rest = {k: v for k, v in item.items() if k not in skip}
        if len(rest) == 1:
            val = next(iter(rest.values()))
        elif not rest:
            val = None
        else:
            val = rest
    return name, val


def _expand_named_data_list(data_list: list) -> Dict[str, Any]:
    """Expand Data[] items with Name attributes into a keyed EventData dict."""
    out: Dict[str, Any] = {}
    for item in data_list:
        pair = _named_data_item_to_pair(item)
        if pair is None:
            continue
        name, val = pair
        out[name] = val
    return out


def _event_data(event: Dict[str, Any]) -> Dict[str, Any]:
    """Return EventData as a keyed dict without dropping named fields.

    Supports:
    - Already-keyed EventData (``--separate-json-attributes`` / flat dump)
    - ``Data[]`` of ``{Name, #text}`` objects (named XML elements)
    - Positional ``Data[]`` for known (channel, event_id) layouts
    - Unknown positional / string Data: preserve siblings + ``_data_raw`` / ``_data_blob``
    """
    ev = event.get("Event") or event
    ed = ev.get("EventData")
    if not ed or not isinstance(ed, dict):
        return {}
    if "Data" not in ed:
        return dict(ed)

    data_list = ed.get("Data")
    siblings = {k: v for k, v in ed.items() if k != "Data" and isinstance(k, str)}

    if isinstance(data_list, str):
        out = dict(siblings)
        out["_data_blob"] = data_list
        out["_data_raw"] = data_list
        return out

    if not isinstance(data_list, list):
        return dict(ed)

    # Prefer Name-attributed Data[] expansion (never discard).
    named = _expand_named_data_list(data_list)
    if named:
        out = dict(siblings)
        out.update(named)
        out["_data_raw"] = data_list
        return out

    channel = _channel(event)
    ev_id = _event_id(event)
    if _is_known_data_layout_event(channel, ev_id):
        name_order = _data_list_name_order(channel, ev_id)  # type: ignore[arg-type]
        out = dict(siblings)
        if name_order:
            for i, name in enumerate(name_order):
                if i < len(data_list) and data_list[i] is not None:
                    out[name] = data_list[i]
        out["_data_raw"] = data_list
        return out

    # Unknown positional / string-ish Data[] — keep full list for forensics.
    out = dict(siblings)
    out["_data_raw"] = data_list
    if data_list:
        if len(data_list) == 1 and isinstance(data_list[0], str):
            out["_data_blob"] = data_list[0]
        else:
            out["_data_blob"] = "\n".join(
                str(x) for x in data_list if x is not None
            )
    return out


def _event_data_get(data: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    """Get first present key from EventData (key or key with different casing)."""
    for k in keys:
        if k in data and data[k] not in (None, ""):
            return data[k]
        # Try title-case and other variants
        for dk, v in data.items():
            if isinstance(dk, str) and dk.lower() == k.lower() and v not in (None, ""):
                return v
    return default


_PLACEHOLDER_USER_VALUES = frozenset({"-", "", "N/A", "n/a", "NULL", "null", "S-1-0-0"})


def _is_placeholder_user(value: Any) -> bool:
    if value is None:
        return True
    return str(value).strip() in _PLACEHOLDER_USER_VALUES


def _parse_kv_text(blob: str) -> Dict[str, str]:
    """Parse PowerShell-style detail blobs (``Key=value`` or ``Key = value`` per line)."""
    out: Dict[str, str] = {}
    for line in blob.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if not line or "=" not in line:
            continue
        key, _, val = line.partition("=")
        norm_key = key.strip().lower().replace(" ", "_")
        val = val.strip()
        if norm_key and val:
            out[norm_key] = val
    return out


def _extract_actor_name(event: Dict[str, Any], data: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """
    Best-effort username for ``actor.user.name`` from EventData, UserData, or PowerShell blobs.

    Used when a dedicated converter did not already set an actor (generic 1008, future Tier 2).
    """
    data = data if data is not None else _event_data(event)

    user_id = _event_data_get(data, "UserId", "UserID", "user_id")
    if user_id and not _is_placeholder_user(user_id):
        return str(user_id).strip()

    context_info = _event_data_get(data, "ContextInfo", "context_info")
    if isinstance(context_info, str) and context_info.strip():
        user_val = _parse_kv_text(context_info).get("user")
        if user_val and not _is_placeholder_user(user_val):
            return user_val

    channel = _channel(event)
    if channel == _normalize_channel("Security"):
        for domain_key, user_key in (
            ("TargetDomainName", "TargetUserName"),
            ("SubjectDomainName", "SubjectUserName"),
        ):
            user = _event_data_get(data, user_key)
            if user and not _is_placeholder_user(user):
                domain = _event_data_get(data, domain_key)
                return _domain_user(domain, user)

    user_field = _event_data_get(data, "User")
    if user_field and not _is_placeholder_user(user_field):
        return str(user_field).strip()

    account = _event_data_get(data, "AccountName", "account_name")
    if account and not _is_placeholder_user(account):
        acct = str(account).strip()
        if acct.startswith(".\\"):
            return acct[2:]
        return acct

    blob = data.get("_data_blob")
    if isinstance(blob, str) and blob.strip():
        user_val = _parse_kv_text(blob).get("user")
        if user_val and not _is_placeholder_user(user_val):
            return user_val

    ud_xml = _user_data_event_xml(event)
    if ud_xml:
        param1 = ud_xml.get("Param1") or ud_xml.get("param1")
        param2 = ud_xml.get("Param2") or ud_xml.get("param2")
        if param1 and not _is_placeholder_user(param1):
            return _domain_user(param2, param1)

    ev = event.get("Event") or event
    ud = ev.get("UserData") or {}
    if isinstance(ud, dict):
        lfc = ud.get("LogFileCleared") or ud.get("logfilecleared") or {}
        if isinstance(lfc, dict):
            un = lfc.get("SubjectUserName") or lfc.get("subjectusername")
            dn = lfc.get("SubjectDomainName") or lfc.get("subjectdomainname")
            if un and not _is_placeholder_user(un):
                return _domain_user(dn, un)

    return None


def _user_data_event_xml(event: Dict[str, Any]) -> Dict[str, Any]:
    """UserData.EventXML for event 1149 (Param1=user, Param2=domain, Param3=IpAddress)."""
    ev = event.get("Event") or event
    ud = ev.get("UserData") or {}
    if isinstance(ud, dict):
        xml = ud.get("EventXML") or ud.get("eventxml") or {}
        if isinstance(xml, dict):
            return xml
    return {}


def _strip_domain_for_sigma_user(actor_name: str) -> str:
    """Domain-stripped username for Sigma-aligned user.name mirror."""
    if "\\" in actor_name:
        return actor_name.split("\\", 1)[1]
    return actor_name


def _finalize_canonical_fields(doc: Dict[str, Any]) -> None:
    """Populate canonical + compatibility fields after dedicated converter and Sigma merge."""
    unmapped = doc.get("unmapped")
    if not isinstance(unmapped, dict):
        unmapped = {}
        doc["unmapped"] = unmapped

    lt = unmapped.get("logon_type")
    if lt is not None and doc.get("logon_type_id") is None:
        try:
            doc["logon_type_id"] = int(lt)
        except (TypeError, ValueError):
            pass

    _enrich_identity_and_host_from_preserved(doc)

    actor = doc.get("actor") or {}
    actor_user = (actor.get("user") or {}).get("name") if isinstance(actor, dict) else None
    if actor_user and isinstance(actor_user, str):
        user_obj = doc.get("user")
        if not isinstance(user_obj, dict) or not user_obj.get("name"):
            doc.setdefault("user", {})["name"] = _strip_domain_for_sigma_user(actor_user)

    meta = doc.setdefault("metadata", {})
    meta.setdefault("mapping_version", EVTX_INDEX_MAPPING_VERSION)


def _walk_evtx_event_data_dicts(evtx_event_data: Any) -> List[Dict[str, Any]]:
    """Yield EventData-like dicts including nested UserData.LogFileCleared."""
    out: List[Dict[str, Any]] = []
    if not isinstance(evtx_event_data, dict):
        return out
    out.append(evtx_event_data)
    ud = evtx_event_data.get("UserData")
    if isinstance(ud, dict):
        out.append(ud)
        lfc = ud.get("LogFileCleared") or ud.get("logfilecleared")
        if isinstance(lfc, dict):
            out.append(lfc)
    # Some 104/1102 shapes place LogFileCleared at top level of preserved blob.
    lfc_top = evtx_event_data.get("LogFileCleared") or evtx_event_data.get("logfilecleared")
    if isinstance(lfc_top, dict):
        out.append(lfc_top)
    return out


def _first_field_from_event_data_blobs(
    blobs: List[Dict[str, Any]], *keys: str
) -> Optional[str]:
    for blob in blobs:
        for key in keys:
            # Case-sensitive then case-insensitive
            if key in blob and blob[key] is not None:
                val = str(blob[key]).strip()
                if val and val != "-":
                    return val
            for k, v in blob.items():
                if str(k).lower() == key.lower() and v is not None:
                    val = str(v).strip()
                    if val and val != "-":
                        return val
    return None


def _baseline_data_blobs(
    doc: Dict[str, Any], event: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Collect EventData-like dicts from live event and/or preserved unmapped fields."""
    blobs: List[Dict[str, Any]] = []
    if event is not None:
        data = _event_data(event)
        if data:
            blobs.append(data)
        blobs.extend(_walk_evtx_event_data_dicts(_tier1_preserve_data(event)))
    unmapped = doc.get("unmapped") if isinstance(doc.get("unmapped"), dict) else {}
    blobs.extend(_walk_evtx_event_data_dicts(unmapped.get("evtx_event_data")))
    flat = doc.get("event_data")
    if isinstance(flat, dict) and flat:
        synthetic: Dict[str, Any] = {}
        for k, v in flat.items():
            if not isinstance(k, str):
                continue
            leaf = k.rsplit(".", 1)[-1]
            if leaf and leaf not in synthetic:
                synthetic[leaf] = v
        if synthetic:
            blobs.append(synthetic)
    return blobs


def _split_user_name_domain(user: Dict[str, Any]) -> None:
    """Prefer OCSF split name + domain over DOMAIN\\\\user in name."""
    name = user.get("name")
    if not isinstance(name, str) or "\\" not in name or user.get("domain"):
        return
    domain, sam = name.split("\\", 1)
    domain = domain.strip()
    sam = sam.strip()
    if domain and sam and not _is_placeholder_user(sam):
        user["domain"] = domain
        user["name"] = normalize_username_canonical(sam)


def _ensure_user_type(user: Dict[str, Any]) -> None:
    user.setdefault("type_id", 1)
    user.setdefault("type", "User")


def _parse_optional_port(value: Any) -> Optional[int]:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s == "-":
        return None
    try:
        port = int(s, 0)
    except (TypeError, ValueError):
        return None
    if 0 < port < 65536:
        return port
    return None


def _parse_optional_pid(value: Any) -> Optional[int]:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s in ("-", "0x0", "0x00"):
        return None
    try:
        pid = int(s, 0)
    except (TypeError, ValueError):
        return None
    if pid > 0:
        return pid
    return None


def _process_fields_from_path(path_or_name: str) -> Dict[str, Any]:
    """Build process name / file.path from Image or ProcessName."""
    s = path_or_name.strip()
    out: Dict[str, Any] = {}
    if not s or s == "-":
        return out
    if "\\" in s or "/" in s:
        out["file"] = {"path": s}
        out["name"] = s.replace("/", "\\").rsplit("\\", 1)[-1]
    else:
        out["name"] = s
    return out


def _windows_level_to_severity_id(level: Any) -> Optional[int]:
    """Map Windows Event.System.Level to OCSF severity_id."""
    try:
        lvl = int(level)
    except (TypeError, ValueError):
        return None
    # 1 Critical, 2 Error, 3 Warning, 4 Information, 0 LogAlways, 5 Verbose
    if lvl == 1:
        return OCSF_SEVERITY_ID_CRITICAL
    if lvl == 2:
        return OCSF_SEVERITY_ID_HIGH
    if lvl == 3:
        return OCSF_SEVERITY_ID_MEDIUM
    if lvl in (0, 4, 5):
        return OCSF_SEVERITY_ID_INFORMATIONAL
    return None


def _fill_endpoint(
    doc: Dict[str, Any],
    key: str,
    *,
    ip: Optional[str] = None,
    name: Optional[str] = None,
    hostname: Optional[str] = None,
    port: Optional[int] = None,
) -> None:
    ep = doc.get(key) if isinstance(doc.get(key), dict) else {}
    ep = dict(ep) if ep else {}
    changed = False
    if ip and not ep.get("ip"):
        ep["ip"] = ip
        changed = True
    if name and not ep.get("name"):
        ep["name"] = name
        changed = True
    if hostname and not ep.get("hostname"):
        ep["hostname"] = hostname
        changed = True
    if port is not None and ep.get("port") is None:
        ep["port"] = port
        changed = True
    if changed:
        doc[key] = ep


def _merge_process_fields(target: Dict[str, Any], fields: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(target) if target else {}
    for k, v in fields.items():
        if k == "file" and isinstance(v, dict):
            file_obj = out.get("file") if isinstance(out.get("file"), dict) else {}
            file_obj = dict(file_obj)
            if v.get("path") and not file_obj.get("path"):
                file_obj["path"] = v["path"]
            if file_obj:
                out["file"] = file_obj
            continue
        if v is not None and out.get(k) is None:
            out[k] = v
    # Legacy EVTX index field used by PowerShell converters.
    if out.get("cmd_line") and not out.get("command_line"):
        out["command_line"] = out["cmd_line"]
    if out.get("command_line") and not out.get("cmd_line"):
        out["cmd_line"] = out["command_line"]
    return out


def _apply_evtx_baseline_ocsf(
    doc: Dict[str, Any], event: Optional[Dict[str, Any]] = None
) -> None:
    """Fill-gaps universal OCSF Host-profile fields for every EVTX document.

    Specialized converters run first; this never overwrites fields they already set.
    Works from a live ``event`` and/or preserved ``unmapped.evtx_event_data`` /
    flattened ``event_data`` (promote path).
    """
    unmapped = doc.get("unmapped")
    if not isinstance(unmapped, dict):
        unmapped = {}
        doc["unmapped"] = unmapped

    blobs = _baseline_data_blobs(doc, event)
    code = str((doc.get("metadata") or {}).get("event_code") or "")

    # --- device (Host profile) ---
    device = doc.get("device") if isinstance(doc.get("device"), dict) else {}
    device = dict(device) if device else {}
    computer = (device.get("name") or "").strip()
    if (not computer or computer == "unknown") and event is not None:
        computer = (_computer(event) or "").strip()
    if not computer or computer == "unknown":
        evtx_sys = unmapped.get("evtx_system")
        if isinstance(evtx_sys, dict):
            computer = str(evtx_sys.get("computer") or "").strip()
    if computer and computer != "unknown":
        device.setdefault("name", computer)
        short = computer.split(".", 1)[0]
        device.setdefault("hostname", short)
        if "." in computer and not device.get("domain"):
            device["domain"] = computer.split(".", 1)[1]
    device.setdefault("type_id", 0)
    device.setdefault("type", "Unknown")
    if not isinstance(device.get("os"), dict) or not device["os"].get("type"):
        device["os"] = {"type_id": 100, "type": "Windows"}
    if device:
        doc["device"] = device

    # --- actor.user (Subject* preferred) + top-level user (Target* preferred) ---
    actor = doc.get("actor") if isinstance(doc.get("actor"), dict) else {}
    actor = dict(actor) if actor else {}
    actor_user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
    actor_user = dict(actor_user) if actor_user else {}
    _split_user_name_domain(actor_user)

    if not actor_user.get("uid"):
        sid = _normalize_trustworthy_sid(
            _first_field_from_event_data_blobs(
                blobs,
                "SubjectUserSid",
                "TargetUserSid",
                "TargetSid",
                "UserSid",
            )
        )
        if sid:
            actor_user["uid"] = sid

    if not actor_user.get("name"):
        un = _first_field_from_event_data_blobs(
            blobs, "SubjectUserName", "TargetUserName", "User", "UserId", "AccountName"
        )
        dn = _first_field_from_event_data_blobs(
            blobs, "SubjectDomainName", "TargetDomainName"
        )
        if un and not _is_placeholder_user(un):
            actor_user["name"] = normalize_username_canonical(str(un).strip())
            if dn and str(dn).strip() not in ("", "-") and not actor_user.get("domain"):
                actor_user["domain"] = str(dn).strip()
            _split_user_name_domain(actor_user)

    if actor_user.get("name") or actor_user.get("uid"):
        _ensure_user_type(actor_user)
        actor["user"] = actor_user

    # Session / logon id
    session = actor.get("session") if isinstance(actor.get("session"), dict) else {}
    session = dict(session) if session else {}
    if not session.get("uid"):
        lid = (
            unmapped.get("logon_id")
            or _first_field_from_event_data_blobs(
                blobs, "SubjectLogonId", "TargetLogonId", "LogonId"
            )
        )
        if lid:
            session["uid"] = str(lid)
            unmapped["logon_id"] = str(lid)
    elif not unmapped.get("logon_id"):
        unmapped["logon_id"] = str(session["uid"])
    if session.get("uid"):
        actor["session"] = session
    if actor:
        doc["actor"] = actor

    if not unmapped.get("logon_id"):
        lid = _first_field_from_event_data_blobs(
            blobs, "SubjectLogonId", "TargetLogonId", "LogonId"
        )
        if lid:
            unmapped["logon_id"] = lid

    # Top-level user (Target* first)
    user_obj = doc.get("user") if isinstance(doc.get("user"), dict) else {}
    user_obj = dict(user_obj) if user_obj else {}
    _split_user_name_domain(user_obj)
    if not user_obj.get("uid"):
        sid = _normalize_trustworthy_sid(
            _first_field_from_event_data_blobs(
                blobs,
                "TargetUserSid",
                "TargetSid",
                "SubjectUserSid",
                "UserSid",
            )
        )
        if sid:
            user_obj["uid"] = sid
    if not user_obj.get("name"):
        un = _first_field_from_event_data_blobs(
            blobs, "TargetUserName", "SubjectUserName", "User", "UserId", "AccountName"
        )
        dn = _first_field_from_event_data_blobs(
            blobs, "TargetDomainName", "SubjectDomainName"
        )
        if un and not _is_placeholder_user(un):
            user_obj["name"] = normalize_username_canonical(str(un).strip())
            if dn and str(dn).strip() not in ("", "-") and not user_obj.get("domain"):
                user_obj["domain"] = str(dn).strip()
            _split_user_name_domain(user_obj)
    # Mirror from actor when still empty (Sigma compat).
    if not user_obj.get("name") and actor_user.get("name"):
        user_obj["name"] = _strip_domain_for_sigma_user(str(actor_user["name"]))
        if actor_user.get("domain") and not user_obj.get("domain"):
            user_obj["domain"] = actor_user["domain"]
        if actor_user.get("uid") and not user_obj.get("uid"):
            user_obj["uid"] = actor_user["uid"]
    if user_obj.get("name") or user_obj.get("uid"):
        _ensure_user_type(user_obj)
        doc["user"] = user_obj

    # Log-clear channel hint (resources stay event-specific).
    if not unmapped.get("cleared_log_channel"):
        if code == "1102":
            unmapped["cleared_log_channel"] = "Security"
        else:
            ch = _first_field_from_event_data_blobs(blobs, "Channel")
            if ch and code == "104":
                unmapped["cleared_log_channel"] = ch
            elif ch and any(
                isinstance(b, dict)
                and (
                    "LogFileCleared" in b
                    or "logfilecleared" in {str(k).lower() for k in b}
                    or "SubjectLogonId" in b
                )
                for b in blobs
            ):
                unmapped["cleared_log_channel"] = ch

    # --- endpoints ---
    src_ip = _normalize_endpoint_ip(
        _first_field_from_event_data_blobs(
            blobs, "IpAddress", "SourceAddress", "ClientAddress", "Source Network Address"
        )
    )
    src_name = _first_field_from_event_data_blobs(
        blobs, "WorkstationName", "Workstation", "SourceHostname"
    )
    src_port = _parse_optional_port(
        _first_field_from_event_data_blobs(blobs, "IpPort", "SourcePort")
    )
    _fill_endpoint(
        doc,
        "src_endpoint",
        ip=src_ip,
        name=src_name,
        hostname=src_name,
        port=src_port,
    )
    dst_ip = _normalize_endpoint_ip(
        _first_field_from_event_data_blobs(
            blobs, "DestAddress", "DestinationIp", "DestinationAddress", "DestIp"
        )
    )
    dst_port = _parse_optional_port(
        _first_field_from_event_data_blobs(blobs, "DestPort", "DestinationPort")
    )
    _fill_endpoint(doc, "dst_endpoint", ip=dst_ip, port=dst_port)

    # --- process / actor.process ---
    proc_fields: Dict[str, Any] = {}
    pid = _parse_optional_pid(
        _first_field_from_event_data_blobs(
            blobs,
            "ProcessId",
            "ProcessID",
            "NewProcessId",
            "SubjectProcessId",
            "CallerProcessId",
            "ClientProcessId",
        )
    )
    if pid is None and event is not None:
        ev = event.get("Event") or event
        system = ev.get("System") if isinstance(ev, dict) else None
        if isinstance(system, dict):
            exe = system.get("Execution")
            if isinstance(exe, dict):
                ea = exe.get("#attributes") or exe.get("Attributes") or {}
                if isinstance(ea, dict):
                    pid = _parse_optional_pid(ea.get("ProcessID") or ea.get("ProcessId"))
    if pid is None:
        evtx_sys = unmapped.get("evtx_system")
        if isinstance(evtx_sys, dict):
            pid = _parse_optional_pid(evtx_sys.get("execution_process_id"))
    if pid is not None:
        proc_fields["pid"] = pid
    image = _first_field_from_event_data_blobs(
        blobs,
        "ProcessName",
        "Image",
        "NewProcessName",
        "CallerProcessName",
        "ClientProcessName",
    )
    if image:
        proc_fields.update(_process_fields_from_path(image))
    cmdline = _first_field_from_event_data_blobs(blobs, "CommandLine", "ProcessCommandLine")
    if cmdline:
        proc_fields["cmd_line"] = cmdline

    parent_fields: Dict[str, Any] = {}
    ppid = _parse_optional_pid(
        _first_field_from_event_data_blobs(blobs, "ParentProcessId", "ParentProcessID")
    )
    if ppid is not None:
        parent_fields["pid"] = ppid
    parent_image = _first_field_from_event_data_blobs(
        blobs, "ParentProcessName", "ParentImage"
    )
    if parent_image:
        parent_fields.update(_process_fields_from_path(parent_image))
    parent_cmd = _first_field_from_event_data_blobs(blobs, "ParentCommandLine")
    if parent_cmd:
        parent_fields["cmd_line"] = parent_cmd

    if proc_fields or parent_fields:
        actor_proc = actor.get("process") if isinstance(actor.get("process"), dict) else {}
        actor_proc = _merge_process_fields(actor_proc, proc_fields)
        if parent_fields:
            parent = (
                actor_proc.get("parent_process")
                if isinstance(actor_proc.get("parent_process"), dict)
                else {}
            )
            actor_proc["parent_process"] = _merge_process_fields(parent, parent_fields)
        if actor_proc:
            actor["process"] = actor_proc
            doc["actor"] = actor

        top_proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        top_proc = _merge_process_fields(top_proc, proc_fields)
        if parent_fields:
            parent = (
                top_proc.get("parent_process")
                if isinstance(top_proc.get("parent_process"), dict)
                else {}
            )
            top_proc["parent_process"] = _merge_process_fields(parent, parent_fields)
        if top_proc:
            doc["process"] = top_proc

    # --- logon_type_id / status_code / win_service ---
    if doc.get("logon_type_id") is None:
        lt = _first_field_from_event_data_blobs(blobs, "LogonType") or unmapped.get(
            "logon_type"
        )
        if lt is not None:
            try:
                doc["logon_type_id"] = int(lt)
            except (TypeError, ValueError):
                pass

    if not doc.get("status_code"):
        status = _first_field_from_event_data_blobs(
            blobs, "Status", "SubStatus", "FailureCode"
        )
        if status:
            doc["status_code"] = status
            unmapped.setdefault("status_code", status)

    win_svc = doc.get("win_service") if isinstance(doc.get("win_service"), dict) else {}
    win_svc = dict(win_svc) if win_svc else {}
    svc_name = _first_field_from_event_data_blobs(blobs, "ServiceName")
    svc_path = _first_field_from_event_data_blobs(
        blobs, "ServiceFileName", "ImagePath"
    )
    if svc_name and not win_svc.get("name"):
        win_svc["name"] = svc_name
    if svc_path and not win_svc.get("cmd_line"):
        win_svc["cmd_line"] = svc_path
    if win_svc:
        doc["win_service"] = win_svc

    # --- severity from System.Level (only when still default Informational) ---
    if doc.get("severity_id") in (None, OCSF_SEVERITY_ID_INFORMATIONAL):
        level = None
        if event is not None:
            ev = event.get("Event") or event
            system = ev.get("System") if isinstance(ev, dict) else None
            if isinstance(system, dict) and system.get("Level") is not None:
                level = system.get("Level")
        if level is None:
            evtx_sys = unmapped.get("evtx_system")
            if isinstance(evtx_sys, dict):
                level = evtx_sys.get("level")
        mapped = _windows_level_to_severity_id(level)
        if mapped is not None:
            doc["severity_id"] = mapped

    # metadata.sequence from EventRecordID when missing
    meta = doc.setdefault("metadata", {})
    if meta.get("sequence") is None:
        evtx_sys = unmapped.get("evtx_system")
        if isinstance(evtx_sys, dict) and evtx_sys.get("event_record_id") is not None:
            try:
                meta["sequence"] = int(evtx_sys["event_record_id"])
            except (TypeError, ValueError):
                meta["sequence"] = evtx_sys["event_record_id"]
    meta.setdefault("mapping_version", EVTX_INDEX_MAPPING_VERSION)
    meta.setdefault("profiles", ["host"])


def _enrich_identity_and_host_from_preserved(doc: Dict[str, Any]) -> None:
    """Backward-compatible alias for promote / finalize — delegates to baseline."""
    _apply_evtx_baseline_ocsf(doc, event=None)


def _log_cleared_identity(
    event: Dict[str, Any],
) -> tuple[Optional[str], Optional[str], Dict[str, Any]]:
    """Return (actor_name, actor_uid, unmapped) for Windows log-clear events.

    Identity of the clearer is ``SubjectUserSid`` → ``actor.user.uid`` (preferred for
    Identity linking). ``SubjectUserName``/domain remain display name only.

    System **104** carries ``Channel`` naming which log was cleared (Application,
    Windows PowerShell, Microsoft-Windows-PowerShell/Operational, Setup, …).
    Security **1102** always means the Security audit log.
    """
    preserve = _tier1_preserve_data(event)
    unmapped_extra = _with_evtx_event_data(preserve, is_rdp=False)
    # Prefer Subject* (cleared-by actor), not Target*.
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        preserve,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    ev = event.get("Event") or event
    ud = ev.get("UserData") or {}
    lfc: Dict[str, Any] = {}
    if isinstance(ud, dict):
        raw_lfc = ud.get("LogFileCleared") or ud.get("logfilecleared") or {}
        if isinstance(raw_lfc, dict):
            lfc = raw_lfc
    if not lfc:
        # EventData-shaped 104 (some parsers) — Channel / Subject* at top level.
        data = _event_data(event)
        if isinstance(data, dict) and (
            data.get("Channel")
            or data.get("SubjectUserSid")
            or data.get("SubjectUserName")
        ):
            lfc = data

    if lfc:
        if not actor_uid:
            actor_uid = _normalize_trustworthy_sid(
                lfc.get("SubjectUserSid") or lfc.get("subjectusersid")
            )
        if "logon_id" not in unmapped_extra:
            lid = lfc.get("SubjectLogonId") or lfc.get("subjectlogonid")
            if lid is not None:
                s = str(lid).strip()
                if s and s != "-":
                    unmapped_extra["logon_id"] = s
        cleared = lfc.get("Channel") or lfc.get("channel")
        if cleared is not None:
            ch = str(cleared).strip()
            if ch and ch != "-":
                unmapped_extra["cleared_log_channel"] = ch

    # 1102 has no Channel field in UserData — Security audit log is implicit.
    ev_id = _event_id(event)
    if ev_id == 1102 and "cleared_log_channel" not in unmapped_extra:
        unmapped_extra["cleared_log_channel"] = "Security"

    actor_name = _log_cleared_actor(event)
    return actor_name or None, actor_uid, unmapped_extra


def _convert_log_cleared(event: Dict[str, Any]) -> Dict[str, Any]:
    """Shared converter for Windows Event Log clear signals (104 / 1102).

    - Security **1102**: Security audit log cleared — SubjectUserSid is the clearer.
    - System **104**: any *other* log cleared (Application, System, PowerShell,
      Setup, …) — ``unmapped.cleared_log_channel`` names which log; SubjectUserSid
      is still the clearer.

    There is no separate PowerShell Event ID for log clear; clearing PowerShell
    Operational/Classic emits System 104 with Channel set to that log name.

    First-class OCSF objects for identity/device come from the universal
    baseline pass; this converter sets severity Medium and cleared-channel
    ``resources[]`` via ``_apply_log_cleared_first_class_objects``.
    """
    actor_name, actor_uid, unmapped_extra = _log_cleared_identity(event)
    time_ms = _evtx_time_to_unix_ms(event)
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        actor_uid=actor_uid,
        unmapped_extra=unmapped_extra,
    )
    # Log clear is a high-signal tampering indicator (T1070.001).
    doc["severity_id"] = OCSF_SEVERITY_ID_MEDIUM
    _apply_log_cleared_first_class_objects(doc, event)
    return doc


def _log_cleared_subject_fields(event: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """Pull Subject* + cleared Channel from LogFileCleared / EventData."""
    out: Dict[str, Optional[str]] = {
        "user": None,
        "domain": None,
        "sid": None,
        "logon_id": None,
        "cleared_channel": None,
    }
    ev = event.get("Event") or event
    ud = ev.get("UserData") or {}
    lfc: Dict[str, Any] = {}
    if isinstance(ud, dict):
        raw = ud.get("LogFileCleared") or ud.get("logfilecleared") or {}
        if isinstance(raw, dict):
            lfc = raw
    if not lfc:
        data = _event_data(event)
        if isinstance(data, dict):
            lfc = data
    if not isinstance(lfc, dict):
        return out
    un = lfc.get("SubjectUserName") or lfc.get("subjectusername")
    dn = lfc.get("SubjectDomainName") or lfc.get("subjectdomainname")
    if un and not _is_placeholder_user(un):
        out["user"] = str(un).strip()
    if dn and str(dn).strip() not in ("", "-"):
        out["domain"] = str(dn).strip()
    out["sid"] = _normalize_trustworthy_sid(
        lfc.get("SubjectUserSid") or lfc.get("subjectusersid")
    )
    lid = lfc.get("SubjectLogonId") or lfc.get("subjectlogonid")
    if lid is not None:
        s = str(lid).strip()
        if s and s != "-":
            out["logon_id"] = s
    ch = lfc.get("Channel") or lfc.get("channel")
    if ch is not None:
        c = str(ch).strip()
        if c and c != "-":
            out["cleared_channel"] = c
    if _event_id(event) == 1102 and not out["cleared_channel"]:
        out["cleared_channel"] = "Security"
    return out


def _cleared_log_display_name(
    channel: Optional[str], *, event_id: Optional[int] = None
) -> str:
    """Short analyst label for which Windows log was cleared."""
    raw = (channel or "").strip()
    if not raw:
        return "Security" if event_id == 1102 else "Event"
    low = raw.lower()
    if low == "security":
        return "Security"
    if low == "system":
        return "System"
    if low == "application":
        return "Application"
    if low == "setup":
        return "Setup"
    if low in ("windows powershell",) or "powershell" in low:
        return "PowerShell"
    if low in ("forwardedevents", "forwarded events"):
        return "ForwardedEvents"
    if "directory service" in low:
        return "Directory Service"
    if "dns server" in low:
        return "DNS Server"
    leaf = raw.rsplit("/", 1)[-1]
    if leaf.lower() == "operational" and "/" in raw:
        provider = raw.split("/", 1)[0]
        return provider.replace("Microsoft-Windows-", "")[:28]
    return leaf.replace("Microsoft-Windows-", "")[:28] or "Event"


def _sam_only(name: Optional[str]) -> Optional[str]:
    """Account name without DOMAIN\\ prefix (domain is shown in session summary)."""
    if name is None:
        return None
    s = str(name).strip()
    if not s or s in ("-",):
        return None
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1].strip()
    return s or None


def _cleared_log_message(
    username: Optional[str],
    channel: Optional[str],
    *,
    event_id: Optional[int] = None,
) -> str:
    log_name = _cleared_log_display_name(channel, event_id=event_id)
    sam = _sam_only(username)
    if sam:
        return f"{sam} cleared the {log_name} Event Log"
    return f"{log_name} Event Log cleared"


def _apply_log_cleared_first_class_objects(
    doc: Dict[str, Any], event: Dict[str, Any]
) -> None:
    """Event-specific log-clear fields: cleared channel → resources[].

    Identity, session, and device come from ``_apply_evtx_baseline_ocsf``.
    """
    fields = _log_cleared_subject_fields(event)
    unmapped = doc.get("unmapped") if isinstance(doc.get("unmapped"), dict) else {}
    cleared = fields.get("cleared_channel") or unmapped.get("cleared_log_channel")
    ev_id = _event_id(event)
    if cleared:
        unmapped["cleared_log_channel"] = cleared
        msg = _cleared_log_message(
            fields.get("user"),
            cleared,
            event_id=ev_id,
        )
        doc["resources"] = [
            {
                "name": cleared,
                "uid": cleared,
                "type": "Windows Event Log Channel",
                "desc": msg,
            }
        ]
        doc["message"] = msg
    doc["unmapped"] = unmapped
    # Ensure Subject* wins for clearer identity before / after baseline.
    sam = fields.get("user")
    domain = fields.get("domain")
    sid = fields.get("sid")
    logon_id = fields.get("logon_id") or unmapped.get("logon_id")
    if sam or sid:
        actor_user: Dict[str, Any] = {"type_id": 1, "type": "User"}
        if sam:
            actor_user["name"] = sam
        if domain:
            actor_user["domain"] = domain
        if sid:
            actor_user["uid"] = sid
        actor: Dict[str, Any] = {"user": actor_user}
        if logon_id:
            actor["session"] = {"uid": str(logon_id)}
            unmapped["logon_id"] = str(logon_id)
        doc["actor"] = actor
        user_obj: Dict[str, Any] = {"type_id": 1, "type": "User"}
        if sam:
            user_obj["name"] = sam
        if domain:
            user_obj["domain"] = domain
        if sid:
            user_obj["uid"] = sid
        doc["user"] = user_obj
    doc["unmapped"] = unmapped


def _convert_1100(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 1100 — Event Log service shut down (often precedes wipe / reboot).

    No Subject SID in the event XML; keep envelope for hunt correlation.
    """
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = {
        "is_rdp": False,
        "event_log_service_shutdown": True,
        "evtx_event_data": _tier1_preserve_data(event),
    }
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        unmapped_extra=unmapped_extra,
    )
    doc["severity_id"] = OCSF_SEVERITY_ID_MEDIUM
    return doc


# ---------- Security 104 / 1102: Log cleared ----------
def _log_cleared_actor(event: Dict[str, Any]) -> Optional[str]:
    """Display name from UserData.LogFileCleared or EventData for 104/1102."""
    ev = event.get("Event") or event
    ud = ev.get("UserData") or {}
    if isinstance(ud, dict):
        lfc = ud.get("LogFileCleared") or ud.get("logfilecleared") or {}
        if isinstance(lfc, dict):
            un = lfc.get("SubjectUserName") or lfc.get("subjectusername")
            dn = lfc.get("SubjectDomainName") or lfc.get("subjectdomainname")
            if un or dn:
                return _domain_user(dn, un)
    data = _event_data(event)
    un = _event_data_get(data, "SubjectUserName")
    dn = _event_data_get(data, "SubjectDomainName")
    if un or dn:
        return _domain_user(dn, un)
    return None


def _convert_104(event: Dict[str, Any]) -> Dict[str, Any]:
    """System 104 — non-Security log cleared (Application / PowerShell / Setup / …)."""
    return _convert_log_cleared(event)


def _convert_1102(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 1102 — Security audit log cleared."""
    return _convert_log_cleared(event)


def _evtx_fingerprint(event: Dict[str, Any]) -> str:
    """Stable fingerprint when EventRecordID is missing."""
    ev = event.get("Event") or event
    try:
        payload = json.dumps(ev, sort_keys=True, default=str)
    except (TypeError, ValueError):
        payload = str(ev)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def compute_evtx_document_id(
    ocsf: Dict[str, Any],
    case_name: str,
    system_name: str,
    raw_event: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Deterministic Elasticsearch _id from evidence identity.

    Components: case, system, channel, computer, EventRecordID, source time.
    """
    meta = ocsf.get("metadata") or {}
    unmapped = ocsf.get("unmapped") or {}
    device = ocsf.get("device") or {}
    record_id = str(meta.get("original_event_uid") or "").strip()
    if not record_id and raw_event:
        record_id = _evtx_fingerprint(raw_event)
    parts = [
        case_name,
        system_name,
        str(meta.get("log_name") or unmapped.get("channel") or ""),
        str(device.get("name") or ""),
        record_id,
        str(ocsf.get("time") or ""),
    ]
    return hashed_document_id(*parts)


def _base_ocsf(
    event: Dict[str, Any],
    time_ms: Optional[int],
    class_uid: int,
    type_uid: int,
    activity_id: int,
    category_uid: int,
    actor_name: Optional[str] = None,
    src_ip: Optional[str] = None,
    unmapped_extra: Optional[Dict[str, Any]] = None,
    disposition_id: Optional[int] = None,
    status_id: Optional[int] = None,
    actor_uid: Optional[str] = None,
) -> Dict[str, Any]:
    """Build base OCSF envelope with device, metadata, unmapped (channel, event_id)."""
    computer = _computer(event)
    channel = _channel(event)
    ev_id = _event_id(event)
    unmapped: Dict[str, Any] = {
        "channel": event.get("Event", {}).get("System", {}).get("Channel") or channel,
        "event_id": ev_id,
    }
    unmapped["time_status"] = _evtx_time_status(event, time_ms)
    if unmapped_extra:
        unmapped.update(unmapped_extra)
    evtx_sys = _evtx_system_summary(event)
    if evtx_sys:
        unmapped["evtx_system"] = evtx_sys
    metadata: Dict[str, Any] = {
        "version": "1.7.0",
        "product": {"name": "FindEvil EVTX Parser", "version": "1.0"},
        "profiles": ["host"],
        "mapping_version": EVTX_INDEX_MAPPING_VERSION,
    }
    metadata.update(_evtx_metadata_from_system(event))
    doc: Dict[str, Any] = {
        "class_uid": class_uid,
        "type_uid": type_uid,
        "activity_id": activity_id,
        "category_uid": category_uid,
        "severity_id": OCSF_SEVERITY_ID_INFORMATIONAL,
        "device": {"name": computer, "type_id": 0},
        "unmapped": unmapped,
        "metadata": metadata,
    }
    if time_ms is not None:
        doc["time"] = time_ms
    if not actor_name:
        actor_name = _extract_actor_name(event)
    if actor_name:
        actor_name = actor_name.strip() or None
    if actor_name and not is_likely_username(actor_name):
        actor_name = None
    uid = _normalize_trustworthy_sid(actor_uid)
    if actor_name or uid:
        user: Dict[str, Any] = {}
        if actor_name:
            user["name"] = normalize_username_canonical(actor_name)
        if uid:
            user["uid"] = uid
        doc["actor"] = {"user": user}
    normalized_ip = _normalize_endpoint_ip(src_ip)
    if normalized_ip:
        doc["src_endpoint"] = {"ip": normalized_ip}
    if disposition_id is not None:
        doc["disposition_id"] = disposition_id
    if status_id is not None:
        doc["status_id"] = status_id
    _merge_sigma_security_eventdata(event, doc)
    _finalize_canonical_fields(doc)
    return doc


def _domain_user(domain: Optional[str], user: Optional[str]) -> str:
    """Build domain\\user; omit domain if empty."""
    if _is_placeholder_user(user):
        return ""
    d = (domain or "").strip()
    u = (user or "").strip()
    if not u:
        return ""
    if d:
        return f"{d}\\{u}"
    return u


def _with_evtx_event_data(data: Optional[Dict[str, Any]] = None, **extra: Any) -> Dict[str, Any]:
    """Build unmapped_extra with optional full EventData preserved for forensic review."""
    out = dict(extra)
    if data:
        out.setdefault("evtx_event_data", data)
    return out


def _tier1_preserve_data(event: Dict[str, Any]) -> Dict[str, Any]:
    """EventData plus UserData for Tier 1 unmapped.evtx_event_data (104/1102/1149)."""
    data: Dict[str, Any] = dict(_event_data(event))
    ev = event.get("Event") or event
    ud = ev.get("UserData")
    if isinstance(ud, dict) and ud:
        if data:
            data["UserData"] = ud
        else:
            return {"UserData": ud}
    return data


# ---------- Security 4624: Successful logon ----------
def _convert_4624(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4624: RDP (Type 10 or 7) -> RDP Activity 4005; else Authentication 3002 Logon."""
    data = _event_data(event)
    logon_type_raw = _event_data_get(data, "LogonType")
    try:
        logon_type = int(logon_type_raw) if logon_type_raw is not None else None
    except (TypeError, ValueError):
        logon_type = None
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    ip = _event_data_get(data, "IpAddress") or ""
    actor_name = _domain_user(target_domain, target_user)
    time_ms = _evtx_time_to_unix_ms(event)
    is_rdp = logon_type in (LOGON_TYPE_RDP_NEW, LOGON_TYPE_RDP_RECONNECT)
    unmapped_extra = _with_evtx_event_data(data, logon_type=logon_type, is_rdp=is_rdp)
    actor_uid = _attach_identity_session_fields(unmapped_extra, data)
    if is_rdp:
        return _base_ocsf(
            event,
            time_ms,
            OCSF_CLASS_UID_RDP_ACTIVITY,
            OCSF_TYPE_UID_RDP_CONNECT,
            1,
            OCSF_CATEGORY_UID_NETWORK,
            actor_name=actor_name,
            src_ip=ip,
            unmapped_extra=unmapped_extra,
            disposition_id=OCSF_DISPOSITION_ID_SUCCESS,
            actor_uid=actor_uid,
        )
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGON,
        OCSF_ACTIVITY_ID_LOGON,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        src_ip=ip,
        unmapped_extra=unmapped_extra,
        disposition_id=OCSF_DISPOSITION_ID_SUCCESS,
        actor_uid=actor_uid,
    )


# ---------- Security 4625: Failed logon ----------
def _convert_4625(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4625 -> Authentication 3002 Logon, disposition Failed."""
    data = _event_data(event)
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    ip = _event_data_get(data, "IpAddress") or ""
    logon_type_raw = _event_data_get(data, "LogonType")
    try:
        logon_type = int(logon_type_raw) if logon_type_raw is not None else None
    except (TypeError, ValueError):
        logon_type = None
    actor_name = _domain_user(target_domain, target_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, logon_type=logon_type, is_rdp=False)
    actor_uid = _attach_identity_session_fields(unmapped_extra, data)
    status = _event_data_get(data, "Status")
    if status is not None:
        unmapped_extra["status_code"] = status
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGON,
        OCSF_ACTIVITY_ID_LOGON,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        src_ip=ip,
        unmapped_extra=unmapped_extra,
        disposition_id=OCSF_DISPOSITION_ID_FAILURE,
        actor_uid=actor_uid,
    )


# ---------- Security 4627: Group membership information ----------
def _convert_4627(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4627 -> Authentication 3002 Other; group SIDs/names for Identity."""
    data = _event_data(event)
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    actor_name = _domain_user(target_domain, target_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    actor_uid = _attach_identity_session_fields(unmapped_extra, data)
    membership = _split_windows_multiline_list(
        _event_data_get(data, "GroupMembership", "MemberName")
    )
    group_sids: List[str] = []
    group_names: List[str] = []
    for item in membership:
        sid = _normalize_trustworthy_sid(item)
        if sid:
            group_sids.append(sid)
        else:
            group_names.append(item)
    if group_sids:
        unmapped_extra["group_sids"] = group_sids
    if group_names:
        unmapped_extra["group_names"] = group_names
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )


# ---------- Security 4634 / 4647: Logoff ----------
def _convert_4634(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4634 -> Authentication 3002 Logoff."""
    data = _event_data(event)
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    actor_name = _domain_user(target_domain, target_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    actor_uid = _attach_identity_session_fields(unmapped_extra, data)
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_LOGOFF,
        OCSF_ACTIVITY_ID_LOGOFF,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )


def _convert_4647(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4647 -> Authentication 3002 Logoff."""
    return _convert_4634(event)


# ---------- Security 4648: Explicit credentials (RunAs) ----------
def _convert_4648(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4648 -> Authentication 3002 Other; Subject + Target in unmapped."""
    data = _event_data(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    actor_name = _domain_user(subject_domain, subject_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(
        data,
        is_rdp=False,
        target_user=_domain_user(target_domain, target_user),
    )
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        data,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )


# ---------- Security 4672: Special privileges assigned ----------
def _convert_4672(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4672 -> Authentication 3002 Other; Se* privileges for Identity."""
    data = _event_data(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    actor_name = _domain_user(subject_domain, subject_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        data,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    privileges = [
        p
        for p in _split_windows_multiline_list(_event_data_get(data, "PrivilegeList"))
        if p.startswith("Se") or p.startswith("se")
    ]
    # Preserve original Se* casing when present
    if privileges:
        unmapped_extra["privilege_names"] = privileges
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_AUTHENTICATION,
        OCSF_TYPE_UID_AUTH_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_IAM,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )


# ---------- Security 4798: User's local group membership was enumerated ----------
def _convert_4798(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4798 — Subject enumerates Target's local group memberships.

    Subject → actor; Target → user; CallerProcess* → process (via baseline/Sigma).
    """
    data = _event_data(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    actor_name = _domain_user(subject_domain, subject_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        data,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )
    # Target user (whose memberships were enumerated)
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    target_sid = _normalize_trustworthy_sid(
        _event_data_get(data, "TargetUserSid", "TargetSid")
    )
    user_obj: Dict[str, Any] = {}
    if target_user and not _is_placeholder_user(target_user):
        user_obj["name"] = normalize_username_canonical(str(target_user).strip())
        if target_domain and str(target_domain).strip() not in ("", "-"):
            user_obj["domain"] = str(target_domain).strip()
        _split_user_name_domain(user_obj)
    if target_sid:
        user_obj["uid"] = target_sid
    if user_obj:
        _ensure_user_type(user_obj)
        doc["user"] = user_obj
    # Caller process
    caller_path = _event_data_get(data, "CallerProcessName")
    caller_pid = _parse_optional_pid(_event_data_get(data, "CallerProcessId"))
    proc: Dict[str, Any] = {}
    if caller_path and str(caller_path).strip() not in ("", "-"):
        proc.update(_process_fields_from_path(str(caller_path).strip()))
    if caller_pid is not None:
        proc["pid"] = caller_pid
    if proc:
        doc["process"] = proc
        actor = doc.get("actor") if isinstance(doc.get("actor"), dict) else {}
        actor = dict(actor) if actor else {}
        actor["process"] = dict(proc)
        doc["actor"] = actor
    # "alice enumerated Administrator's local groups (explorer.exe)"
    subject_label = _sam_only(actor_name)
    target_label = _sam_only(_domain_user(target_domain, target_user) or None)
    proc_leaf = None
    if caller_path and str(caller_path).strip() not in ("", "-"):
        proc_leaf = str(caller_path).replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
    proc_part = f" ({proc_leaf})" if proc_leaf else ""
    if subject_label and target_label:
        if subject_label.casefold() == target_label.casefold():
            doc["message"] = f"{subject_label} enumerated their own local groups{proc_part}"
        else:
            doc["message"] = (
                f"{subject_label} enumerated {target_label}'s local groups{proc_part}"
            )
    elif subject_label:
        doc["message"] = f"{subject_label} enumerated local group membership{proc_part}"
    elif target_label:
        doc["message"] = f"{target_label}'s local groups enumerated{proc_part}"
    else:
        doc["message"] = f"Local group membership enumerated{proc_part}"
    return doc


# ---------- Security 5379: Credential Manager credentials were read ----------
def _convert_5379(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 5379 — Credential Manager vault read under Subject session."""
    data = _event_data(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    actor_name = _domain_user(subject_domain, subject_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        data,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    target_name = _event_data_get(data, "TargetName")
    if target_name and str(target_name).strip() not in ("", "-"):
        unmapped_extra["credential_target"] = str(target_name).strip()
    count_raw = _event_data_get(data, "CountOfCredentialsReturned")
    if count_raw is not None:
        try:
            unmapped_extra["count_of_credentials_returned"] = int(count_raw)
        except (TypeError, ValueError):
            unmapped_extra["count_of_credentials_returned"] = count_raw
    ret = _event_data_get(data, "ReturnCode")
    if ret is not None:
        unmapped_extra["return_code"] = ret
        try:
            unmapped_extra["credential_read_succeeded"] = int(ret) == 0
        except (TypeError, ValueError):
            unmapped_extra["credential_read_succeeded"] = str(ret).strip() in (
                "0",
                "0x0",
                "0x00",
            )
    read_op = _event_data_get(data, "ReadOperation")
    if read_op is not None:
        unmapped_extra["read_operation"] = read_op
    cred_type = _event_data_get(data, "Type")
    if cred_type is not None:
        unmapped_extra["credential_read_type"] = cred_type

    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )
    # "alice successfully read 1 from Credential Manager (virtualapp/didlogical)"
    who = _sam_only(actor_name)
    succeeded = unmapped_extra.get("credential_read_succeeded")
    count_val = unmapped_extra.get("count_of_credentials_returned")
    if succeeded is True:
        verb = "successfully read"
    elif succeeded is False:
        verb = "failed to read"
    else:
        verb = "read"
    if isinstance(count_val, int):
        count_part = (
            "1 credential" if count_val == 1 else f"{count_val} credentials"
        )
    else:
        count_part = "credentials"
    target_short = None
    if target_name and str(target_name).strip() not in ("", "-"):
        raw_t = str(target_name).strip()
        m_target = None
        for needle in ("target=", "Target="):
            if needle in raw_t:
                m_target = raw_t.split(needle, 1)[-1].split(";", 1)[0].strip()
                break
        if m_target:
            target_short = m_target
        elif "name=" in raw_t.lower():
            target_short = raw_t.split("name=", 1)[-1].split(";", 1)[0].strip()
            low = raw_t.lower()
            if "(token)" in low:
                target_short = f"token {target_short}"
            elif "(cert)" in low:
                target_short = f"cert {target_short}"
        else:
            target_short = (
                raw_t.replace("WindowsLive:", "")
                .replace("MicrosoftAccount:", "")
                .replace("LegacyGeneric:", "")
            )
        if len(target_short) > 40:
            target_short = target_short[:39] + "…"
    if who:
        msg = f"{who} {verb} {count_part} from Credential Manager"
    else:
        msg = f"{verb} {count_part} from Credential Manager"
    if target_short:
        msg = f"{msg} ({target_short})"
    doc["message"] = msg
    if target_name and str(target_name).strip() not in ("", "-"):
        doc["resources"] = [
            {
                "name": str(target_name).strip(),
                "type": "Credential Manager target",
            }
        ]
    client_pid = _parse_optional_pid(_event_data_get(data, "ClientProcessId"))
    if client_pid is not None:
        proc = doc.get("process") if isinstance(doc.get("process"), dict) else {}
        proc = dict(proc) if proc else {}
        proc["pid"] = client_pid
        doc["process"] = proc
        actor = doc.get("actor") if isinstance(doc.get("actor"), dict) else {}
        actor = dict(actor) if actor else {}
        actor_proc = actor.get("process") if isinstance(actor.get("process"), dict) else {}
        actor_proc = dict(actor_proc) if actor_proc else {}
        actor_proc["pid"] = client_pid
        actor["process"] = actor_proc
        doc["actor"] = actor
    return doc


# ---------- Security 4697 / System 7045: Service installation ----------
def _convert_service_install(
    event: Dict[str, Any],
    *,
    preserve_event_data: bool = True,
) -> Dict[str, Any]:
    """Windows Service Activity 201004 for service installation events."""
    data = _event_data(event)
    service_name = _event_data_get(data, "ServiceName")
    service_file = _event_data_get(data, "ServiceFileName", "ImagePath")
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    actor_name = _domain_user(subject_domain, subject_user) or None
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = (
        _with_evtx_event_data(data, is_rdp=False)
        if preserve_event_data
        else {"is_rdp": False}
    )
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_WINDOWS_SERVICE_ACTIVITY,
        OCSF_TYPE_UID_WIN_SVC_CREATE,
        1,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=actor_name or None,
        unmapped_extra=unmapped_extra,
    )
    win_svc: Dict[str, Any] = {}
    if service_name:
        win_svc["name"] = service_name
    if service_file:
        win_svc["cmd_line"] = service_file
    if win_svc:
        doc["win_service"] = win_svc
    return doc


def _convert_4697(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4697 — A service was installed in the system."""
    return _convert_service_install(event)


def _convert_7045(event: Dict[str, Any]) -> Dict[str, Any]:
    """System 7045 — A service was installed in the system."""
    return _convert_service_install(event)


# ---------- TerminalServices 1149: RDP connection (inbound / server-side) ----------
def _convert_1149(event: Dict[str, Any]) -> Dict[str, Any]:
    """TerminalServices 1149 -> RDP Activity 4005.

    Inbound RDP authentication on the host that logged the event:
    Param1=user, Param2=domain, Param3=client IpAddress.
    src_endpoint = remote client; dst_endpoint = this host (Computer).
    """
    ud = _user_data_event_xml(event)
    param1 = ud.get("Param1") or ud.get("param1")
    param2 = ud.get("Param2") or ud.get("param2")
    param3 = ud.get("Param3") or ud.get("param3")
    actor_name = _domain_user(param2, param1)
    time_ms = _evtx_time_to_unix_ms(event)
    preserve = _tier1_preserve_data(event)
    if not preserve and ud:
        preserve = {"EventXML": ud}
    unmapped_extra = _with_evtx_event_data(
        preserve, is_rdp=True, rdp_role="server"
    )
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        OCSF_TYPE_UID_RDP_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_NETWORK,
        actor_name=actor_name,
        src_ip=param3,
        unmapped_extra=unmapped_extra,
    )
    computer = _computer(event)
    host = _host_label_for_message(computer)
    # dst = this host (RDP server receiving the connection)
    if computer and computer != "unknown":
        _fill_dst_endpoint_from_server(doc, computer)

    src_label = None
    src_ep = doc.get("src_endpoint") if isinstance(doc.get("src_endpoint"), dict) else {}
    if isinstance(src_ep, dict) and src_ep.get("ip"):
        src_label = str(src_ep["ip"])
    elif param3 is not None and str(param3).strip() not in ("", "-"):
        src_label = str(param3).strip()

    user_label = ""
    actor_user = (
        ((doc.get("actor") or {}).get("user") or {})
        if isinstance(doc.get("actor"), dict)
        else {}
    )
    if isinstance(actor_user, dict):
        un = actor_user.get("name")
        dn = actor_user.get("domain")
        if un and dn:
            user_label = f"{dn}\\{un}"
        elif un:
            user_label = str(un)
    if not user_label and actor_name:
        user_label = actor_name

    if src_label and host and user_label:
        doc["message"] = f"RDP logon from {src_label} to {host} as {user_label}"
    elif src_label and host:
        doc["message"] = f"RDP logon from {src_label} to {host}"
    elif src_label and user_label:
        doc["message"] = f"RDP logon from {src_label} as {user_label}"
    elif host and user_label:
        doc["message"] = f"RDP logon to {host} as {user_label}"
    elif src_label:
        doc["message"] = f"RDP logon from {src_label}"
    else:
        doc["message"] = "RDP logon"
    return doc


# ---------- TerminalServices 21, 22, 23, 24, 25, 40: session lifecycle ----------
def _ts_user_and_ip(data: Dict[str, Any]) -> tuple[Optional[str], Optional[str]]:
    """User and Source IP from TerminalServices EventData (User, Source Network Address / SourceAddress)."""
    user = _event_data_get(data, "User")
    if not user and isinstance(user, str):
        user = None
    elif user and "\\" in str(user):
        user = str(user).strip()
    else:
        # User might be just username; no domain
        user = (user or "").strip() or None
    ip = _event_data_get(data, "Source Network Address", "SourceAddress") or None
    if ip:
        ip = str(ip).strip() or None
    return user, ip


def _convert_ts_session(
    event: Dict[str, Any],
    *,
    type_uid: int,
    activity_id: int,
    rdp_disconnect_reason: Optional[Any] = None,
) -> Dict[str, Any]:
    """Shared Terminal Services LocalSessionManager session lifecycle converter."""
    data = _event_data(event)
    user, ip = _ts_user_and_ip(data)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=True)
    _attach_identity_session_fields(unmapped_extra, data)
    if rdp_disconnect_reason is not None:
        unmapped_extra["rdp_disconnect_reason"] = rdp_disconnect_reason
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_NETWORK,
        actor_name=user or None,
        src_ip=ip,
        unmapped_extra=unmapped_extra,
    )


def _convert_21(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 21: Session logon succeeded -> RDP 4005."""
    return _convert_ts_session(
        event, type_uid=OCSF_TYPE_UID_RDP_CONNECT, activity_id=1
    )


def _convert_22(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 22: Shell start -> RDP 4005 Other."""
    return _convert_ts_session(
        event, type_uid=OCSF_TYPE_UID_RDP_OTHER, activity_id=OCSF_ACTIVITY_ID_OTHER
    )


def _convert_23(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 23: Session logged off -> RDP 4005 Other."""
    return _convert_ts_session(
        event, type_uid=OCSF_TYPE_UID_RDP_OTHER, activity_id=OCSF_ACTIVITY_ID_OTHER
    )


def _convert_24(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 24: Session disconnected -> RDP 4005 Other."""
    return _convert_ts_session(
        event, type_uid=OCSF_TYPE_UID_RDP_OTHER, activity_id=OCSF_ACTIVITY_ID_OTHER
    )


def _convert_25(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 25: RDP reconnecting to existing session -> RDP 4005 Other."""
    return _convert_ts_session(
        event, type_uid=OCSF_TYPE_UID_RDP_OTHER, activity_id=OCSF_ACTIVITY_ID_OTHER
    )


def _convert_40(event: Dict[str, Any]) -> Dict[str, Any]:
    """TS 40: Session disconnected with reason code -> RDP 4005 Other; store reason in unmapped.rdp_disconnect_reason."""
    data = _event_data(event)
    reason_raw = _event_data_get(data, "Reason", "DisconnectReason", "ReasonCode")
    try:
        reason_code = int(reason_raw) if reason_raw is not None else None
    except (TypeError, ValueError):
        reason_code = reason_raw
    return _convert_ts_session(
        event,
        type_uid=OCSF_TYPE_UID_RDP_OTHER,
        activity_id=OCSF_ACTIVITY_ID_OTHER,
        rdp_disconnect_reason=reason_code,
    )


# ---------- TerminalServices-RDPClient/Operational (outbound client) ----------
def _system_security_userid(event: Dict[str, Any]) -> Optional[str]:
    """SID from Event.System.Security UserID (common on Operational channels)."""
    ev = event.get("Event") or event
    system = ev.get("System") if isinstance(ev, dict) else None
    if not isinstance(system, dict):
        return None
    sec = system.get("Security")
    if not isinstance(sec, dict):
        return None
    attrs = sec.get("#attributes") or sec.get("Attributes") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    raw = sec.get("UserID") or sec.get("UserId") or attrs.get("UserID") or attrs.get("UserId")
    return _normalize_trustworthy_sid(raw)


def _rdp_client_server_target(data: Dict[str, Any]) -> Optional[str]:
    """Destination server from RDPClient EventData (Name=Server Name / Value=…)."""
    name = _event_data_get(data, "Name")
    value = _event_data_get(data, "Value")
    if value is not None and str(value).strip() not in ("", "-"):
        if name is None or str(name).strip().lower() in ("server name", "server", ""):
            return str(value).strip()
    for key in ("ServerName", "Server", "Destination", "RemoteServer"):
        v = _event_data_get(data, key)
        if v is not None and str(v).strip() not in ("", "-"):
            return str(v).strip()
    return None


def _fill_src_endpoint_from_host(doc: Dict[str, Any], computer: str) -> None:
    """src_endpoint = initiating host (device Computer): IP if possible, else hostname."""
    comp = (computer or "").strip()
    if not comp or comp == "unknown":
        return
    ip = _normalize_endpoint_ip(comp)
    if ip:
        _fill_endpoint(doc, "src_endpoint", ip=ip, name=comp, hostname=comp)
        return
    host_short = comp.split(".", 1)[0] if "." in comp else comp
    _fill_endpoint(doc, "src_endpoint", name=comp, hostname=host_short)


def _fill_dst_endpoint_from_server(doc: Dict[str, Any], server: str) -> None:
    """dst_endpoint = RDP destination (IP or hostname from EventData Value)."""
    target = (server or "").strip()
    if not target:
        return
    ip = _normalize_endpoint_ip(target)
    if ip:
        _fill_endpoint(doc, "dst_endpoint", ip=ip, name=target)
        return
    host_short = target.split(".", 1)[0] if "." in target else target
    _fill_endpoint(doc, "dst_endpoint", name=target, hostname=host_short)


def _host_label_for_message(computer: str) -> str:
    """Short host label for RDPClient message (hostname without DNS suffix)."""
    comp = (computer or "").strip()
    if not comp or comp == "unknown":
        return ""
    return comp.split(".", 1)[0] if "." in comp else comp


def _convert_rdp_client_connect(
    event: Dict[str, Any],
    *,
    type_uid: int,
    activity_id: int,
    message_verb: str,
    disposition_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Outbound RDPClient connect/connected → RDP Activity 4005.

    src_endpoint = initiating host (System.Computer / device).
    dst_endpoint = remote server (EventData Value when Name is Server Name).
    Keywords (e.g. 0x4000…) are preserved on evtx_system only — not Audit Success.
    """
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    server = _rdp_client_server_target(data)
    unmapped_extra = _with_evtx_event_data(
        data,
        is_rdp=True,
        rdp_role="client",
    )
    if server:
        unmapped_extra["rdp_server"] = server
    actor_uid = _system_security_userid(event)
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_RDP_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_NETWORK,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
        disposition_id=disposition_id,
    )
    computer = _computer(event)
    _fill_src_endpoint_from_host(doc, computer)
    host = _host_label_for_message(computer)
    if server:
        _fill_dst_endpoint_from_server(doc, server)
    if host and server:
        # FROM (initiating host) then TO (RDP server)
        doc["message"] = f"{message_verb} from {host} to {server}"
    elif server:
        doc["message"] = f"{message_verb} to {server}"
    elif host:
        doc["message"] = f"{message_verb} from {host}"
    else:
        doc["message"] = message_verb.rstrip()
    return doc


def _convert_rdp_client_1024(event: Dict[str, Any]) -> Dict[str, Any]:
    """RDPClient 1024 — ClientActiveX is trying to connect to the server."""
    return _convert_rdp_client_connect(
        event,
        type_uid=OCSF_TYPE_UID_RDP_CONNECT,
        activity_id=1,
        message_verb="RDP client connecting",
    )


def _convert_rdp_client_1025(event: Dict[str, Any]) -> Dict[str, Any]:
    """RDPClient 1025 — ClientActiveX has connected to the server."""
    return _convert_rdp_client_connect(
        event,
        type_uid=OCSF_TYPE_UID_RDP_CONNECT,
        activity_id=1,
        message_verb="RDP client connected",
        disposition_id=OCSF_DISPOSITION_ID_SUCCESS,
    )


# ---------- PowerShell session correlation ----------
def _ps_blob_kv(data: Dict[str, Any]) -> Dict[str, str]:
    blob = data.get("_data_blob")
    if isinstance(blob, str) and blob.strip():
        return _parse_kv_text(blob)
    return {}


def _ps_session_correlation(data: Dict[str, Any]) -> Dict[str, Any]:
    """Host/runspace IDs for PowerShell hunt sequencing (400 → 600 → 4104 → 403)."""
    kv = _ps_blob_kv(data)
    host_id = _event_data_get(data, "HostId", "HostID", "host_id") or kv.get("hostid")
    runspace_id = _event_data_get(data, "RunspaceId", "RunspaceID", "runspace_id") or kv.get("runspaceid")
    out: Dict[str, Any] = {}
    if host_id:
        out["ps_host_id"] = str(host_id).strip()
    if runspace_id:
        out["ps_runspace_id"] = str(runspace_id).strip()
    if host_id and runspace_id:
        key = f"{host_id}|{runspace_id}"
        out["ps_session_key"] = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
    return out


def _defender_finding_uid(time_ms: Optional[int], *parts: Any) -> str:
    key = ":".join(str(p) for p in (time_ms,) + parts if p not in (None, ""))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


# ---------- Windows PowerShell 400 / 403: engine lifecycle (Process Activity) ----------
def _convert_powershell_engine(
    event: Dict[str, Any],
    *,
    activity_id: int,
    type_uid: int,
) -> Dict[str, Any]:
    data = _event_data(event)
    kv = _ps_blob_kv(data)
    host_app = kv.get("hostapplication") or _event_data_get(data, "HostApplication")
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra: Dict[str, Any] = {"is_rdp": False, "evtx_event_data": data}
    unmapped_extra.update(_ps_session_correlation(data))
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )
    if host_app:
        doc["process"] = {"name": "powershell.exe", "command_line": host_app, "cmd_line": host_app}
    return doc


def _convert_400(event: Dict[str, Any]) -> Dict[str, Any]:
    """Windows PowerShell 400 — engine state Available (Launch)."""
    return _convert_powershell_engine(
        event, activity_id=OCSF_ACTIVITY_ID_LAUNCH, type_uid=OCSF_TYPE_UID_PROCESS_LAUNCH
    )


def _convert_403(event: Dict[str, Any]) -> Dict[str, Any]:
    """Windows PowerShell 403 — engine state Stopped (Terminate)."""
    return _convert_powershell_engine(
        event, activity_id=OCSF_ACTIVITY_ID_TERMINATE, type_uid=OCSF_TYPE_UID_PROCESS_TERMINATE
    )


# ---------- Windows PowerShell 600: provider load (Script Activity Other) ----------
def _convert_600(event: Dict[str, Any]) -> Dict[str, Any]:
    data = _event_data(event)
    kv = _ps_blob_kv(data)
    provider = (
        _event_data_get(data, "ProviderName", "Provider Name")
        or kv.get("providername")
        or kv.get("newproviderstate")
    )
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra: Dict[str, Any] = {"is_rdp": False, "evtx_event_data": data}
    unmapped_extra.update(_ps_session_correlation(data))
    if provider:
        unmapped_extra["provider_name"] = provider
    return _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_APPLICATION,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )


# ---------- PowerShell Operational 4103 / 4104 (Script Activity) ----------
def _convert_4103(event: Dict[str, Any]) -> Dict[str, Any]:
    data = _event_data(event)
    payload = _event_data_get(data, "Payload")
    context_info = _event_data_get(data, "ContextInfo", "context_info")
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra: Dict[str, Any] = {"is_rdp": False, "evtx_event_data": data}
    unmapped_extra.update(_ps_session_correlation(data))
    if context_info:
        unmapped_extra["context_info"] = context_info
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_APPLICATION,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )
    if payload:
        doc["script"] = {"script_content": payload}
    return doc


def _convert_4104(event: Dict[str, Any]) -> Dict[str, Any]:
    data = _event_data(event)
    script_text = _event_data_get(data, "ScriptBlockText", "ScriptBlocktext")
    script_id = _event_data_get(data, "ScriptBlockId", "ScriptBlockID")
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra: Dict[str, Any] = {"is_rdp": False, "evtx_event_data": data}
    unmapped_extra.update(_ps_session_correlation(data))
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_SCRIPT_ACTIVITY,
        OCSF_TYPE_UID_SCRIPT_EXECUTE,
        OCSF_ACTIVITY_ID_LAUNCH,
        OCSF_CATEGORY_UID_APPLICATION,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )
    script_obj: Dict[str, Any] = {}
    if script_text:
        script_obj["script_content"] = script_text
    if script_id:
        script_obj["uid"] = str(script_id)
    if script_obj:
        doc["script"] = script_obj
    return doc


# ---------- Windows Defender 1116 / 1117 (Detection Finding) ----------
def _convert_defender_detection(
    event: Dict[str, Any],
    *,
    activity_id: int,
    type_uid: int,
) -> Dict[str, Any]:
    data = _event_data(event)
    threat = _event_data_get(data, "Threat Name", "ThreatName", "threat_name")
    path = _event_data_get(data, "Path", "path")
    action = _event_data_get(data, "Action Name", "ActionName", "action_name")
    category = _event_data_get(data, "Category Name", "CategoryName", "category_name")
    detection_user = _event_data_get(data, "Detection User", "DetectionUser", "User")
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra: Dict[str, Any] = {"is_rdp": False, "evtx_event_data": data}
    if category:
        unmapped_extra["detection_category"] = category
    if action:
        unmapped_extra["defender_action"] = action
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_DETECTION_FINDING,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_FINDINGS,
        actor_name=detection_user or None,
        unmapped_extra=unmapped_extra,
    )
    doc["is_alert"] = True
    doc["severity_id"] = 4
    if threat or path:
        finding: Dict[str, Any] = {
            "uid": _defender_finding_uid(time_ms, threat, path, _event_id(event)),
        }
        if threat:
            finding["title"] = threat
        if path:
            finding["desc"] = path
        doc["finding_info"] = finding
        if threat:
            doc["message"] = f"Microsoft Defender: {threat}"
            if path:
                doc["message"] += f" ({path})"
    if path:
        name = os.path.basename(path.replace("/", os.sep)) or path
        doc["file"] = {"path": path, "name": name, "type_id": 1}
        doc["observables"] = [{"type_id": 45, "value": path}]
    return doc


def _convert_1116(event: Dict[str, Any]) -> Dict[str, Any]:
    """Defender 1116 — malware detected."""
    return _convert_defender_detection(
        event, activity_id=OCSF_ACTIVITY_ID_CREATE, type_uid=OCSF_TYPE_UID_DETECTION_CREATE
    )


def _convert_1117(event: Dict[str, Any]) -> Dict[str, Any]:
    """Defender 1117 — remediation action taken."""
    return _convert_defender_detection(
        event, activity_id=OCSF_ACTIVITY_ID_UPDATE, type_uid=OCSF_TYPE_UID_DETECTION_UPDATE
    )


# ---------- Security 4946–4958: Windows Firewall policy / rule changes ----------
_FIREWALL_POLICY_EVENT_META: Dict[int, tuple[str, str]] = {
    # event_id → (firewall_change_activity, summary)
    4946: ("create", "Windows Firewall rule added"),
    4947: ("update", "Windows Firewall rule modified"),
    4948: ("delete", "Windows Firewall rule deleted"),
    4950: ("other", "Windows Firewall setting changed"),
    4954: ("other", "Windows Firewall Group Policy settings applied"),
    4956: ("other", "Windows Firewall active profile changed"),
    4957: ("other", "Windows Firewall did not apply a rule"),
    4958: ("other", "Windows Firewall rule apply error"),
}


def _convert_firewall_policy_change(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4946–4958 family — WFAS rule/setting policy changes → Network Activity 4001."""
    data = _event_data(event)
    ev_id = _event_id(event) or 0
    activity_key, summary = _FIREWALL_POLICY_EVENT_META.get(
        ev_id, ("other", "Windows Firewall policy change")
    )
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    actor_name = _domain_user(subject_domain, subject_user)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(data, is_rdp=False)
    unmapped_extra["firewall_change_activity"] = activity_key
    rule_id = _event_data_get(data, "RuleId", "RuleID")
    rule_name = _event_data_get(data, "RuleName")
    profile = _event_data_get(data, "ProfileChanged", "Profile")
    if rule_id and str(rule_id).strip() not in ("", "-"):
        unmapped_extra["firewall_rule_id"] = str(rule_id).strip()
    if rule_name and str(rule_name).strip() not in ("", "-"):
        unmapped_extra["firewall_rule_name"] = str(rule_name).strip()
    if profile and str(profile).strip() not in ("", "-"):
        unmapped_extra["firewall_profile"] = str(profile).strip()
    setting_type = _event_data_get(data, "SettingType", "SettingValueType")
    if setting_type and str(setting_type).strip() not in ("", "-"):
        unmapped_extra["firewall_setting_type"] = str(setting_type).strip()
    actor_uid = _attach_identity_session_fields(
        unmapped_extra,
        data,
        prefer_target_sid=False,
        prefer_target_logon=False,
    )
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_NETWORK_ACTIVITY,
        OCSF_TYPE_UID_NETWORK_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_NETWORK,
        actor_name=actor_name,
        unmapped_extra=unmapped_extra,
        actor_uid=actor_uid,
    )
    # Human-readable message for search / UI
    name_part = ""
    if rule_name and str(rule_name).strip() not in ("", "-"):
        name_part = f": {str(rule_name).strip()}"
    elif rule_id and str(rule_id).strip() not in ("", "-"):
        name_part = f": {str(rule_id).strip()}"
    doc["message"] = f"{summary}{name_part}"
    return doc


# ---------- Windows Process Activity: Security 4688/4689 & Sysmon 1/5 ----------
_SYSMON_HASH_ALGORITHMS: Dict[str, tuple[int, str]] = {
    "MD5": (1, "MD5"),
    "SHA1": (2, "SHA-1"),
    "SHA256": (3, "SHA-256"),
    "SHA512": (4, "SHA-512"),
    "IMPHASH": (99, "IMPHASH"),
}


def _parse_sysmon_hashes(raw: Any) -> list[Dict[str, Any]]:
    if not isinstance(raw, str) or not raw.strip():
        return []
    out: list[Dict[str, Any]] = []
    for part in raw.split(","):
        if "=" not in part:
            continue
        algo, val = part.split("=", 1)
        algo_key = algo.strip().upper()
        val_clean = val.strip()
        if not val_clean:
            continue
        algo_id, algo_label = _SYSMON_HASH_ALGORITHMS.get(algo_key, (99, algo_key))
        out.append({"algorithm_id": algo_id, "algorithm": algo_label, "value": val_clean})
    return out


def _convert_4688(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4688 — A new process has been created (OCSF 1007 Launch)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    subject_sid = _event_data_get(data, "SubjectUserSid")
    target_user = _event_data_get(data, "TargetUserName")
    target_domain = _event_data_get(data, "TargetDomainName")
    target_sid = _event_data_get(data, "TargetUserSid")
    new_proc_name = _event_data_get(data, "NewProcessName")
    new_proc_id = _parse_optional_pid(_event_data_get(data, "NewProcessId"))
    cmd_line = _event_data_get(data, "CommandLine")
    parent_name = _event_data_get(data, "ParentProcessName", "ProcessName")
    parent_pid = _parse_optional_pid(_event_data_get(data, "ProcessId"))
    token_elevation = _event_data_get(data, "TokenElevationType")

    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    if token_elevation and str(token_elevation).strip() not in ("", "-"):
        unmapped_extra["token_elevation_type"] = str(token_elevation).strip()

    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_LAUNCH,
        OCSF_ACTIVITY_ID_LAUNCH,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_domain_user(subject_domain, subject_user) or None,
        actor_uid=subject_sid,
        unmapped_extra=unmapped_extra,
    )

    proc: Dict[str, Any] = {}
    if isinstance(new_proc_name, str) and new_proc_name.strip() not in ("", "-"):
        proc.update(_process_fields_from_path(new_proc_name))
    if new_proc_id is not None:
        proc["pid"] = new_proc_id
    if isinstance(cmd_line, str) and cmd_line.strip() not in ("", "-"):
        proc["cmd_line"] = cmd_line.strip()

    parent_proc: Dict[str, Any] = {}
    if isinstance(parent_name, str) and parent_name.strip() not in ("", "-"):
        parent_proc.update(_process_fields_from_path(parent_name))
    if parent_pid is not None:
        parent_proc["pid"] = parent_pid
    if parent_proc:
        proc["parent_process"] = parent_proc
    if proc:
        doc["process"] = proc

    t_user_str = _domain_user(target_domain, target_user)
    t_sid = _normalize_trustworthy_sid(target_sid)
    if t_user_str or t_sid:
        u: Dict[str, Any] = {}
        if t_user_str:
            u["name"] = normalize_username_canonical(t_user_str)
            _split_user_name_domain(u)
        if t_sid:
            u["uid"] = t_sid
        _ensure_user_type(u)
        doc["user"] = u

    label = proc.get("name") or new_proc_name or "unknown"
    doc["message"] = f"Process created: {label}"
    return doc


def _convert_4689(event: Dict[str, Any]) -> Dict[str, Any]:
    """Security 4689 — A process has exited (OCSF 1007 Terminate)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    subject_user = _event_data_get(data, "SubjectUserName")
    subject_domain = _event_data_get(data, "SubjectDomainName")
    subject_sid = _event_data_get(data, "SubjectUserSid")
    proc_name = _event_data_get(data, "ProcessName")
    proc_id = _parse_optional_pid(_event_data_get(data, "ProcessId"))
    exit_status = _event_data_get(data, "Status")

    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    if exit_status is not None and str(exit_status).strip() not in ("", "-"):
        unmapped_extra["exit_status"] = str(exit_status).strip()

    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_TERMINATE,
        OCSF_ACTIVITY_ID_TERMINATE,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_domain_user(subject_domain, subject_user) or None,
        actor_uid=subject_sid,
        unmapped_extra=unmapped_extra,
    )
    proc: Dict[str, Any] = {}
    if isinstance(proc_name, str) and proc_name.strip() not in ("", "-"):
        proc.update(_process_fields_from_path(proc_name))
    if proc_id is not None:
        proc["pid"] = proc_id
    if proc:
        doc["process"] = proc

    label = proc.get("name") or proc_name or "unknown"
    doc["message"] = f"Process exited: {label}"
    return doc


def _convert_sysmon_1(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 1 — Process creation (OCSF 1007 Launch)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    image = _event_data_get(data, "Image")
    pid = _parse_optional_pid(_event_data_get(data, "ProcessId"))
    proc_guid = _event_data_get(data, "ProcessGuid")
    cmd_line = _event_data_get(data, "CommandLine")
    current_dir = _event_data_get(data, "CurrentDirectory")
    user_raw = _event_data_get(data, "User")
    hashes = _parse_sysmon_hashes(_event_data_get(data, "Hashes"))
    company = _event_data_get(data, "Company")
    original_file_name = _event_data_get(data, "OriginalFileName")
    integrity_level = _event_data_get(data, "IntegrityLevel")
    parent_image = _event_data_get(data, "ParentImage")
    parent_pid = _parse_optional_pid(_event_data_get(data, "ParentProcessId"))
    parent_guid = _event_data_get(data, "ParentProcessGuid")
    parent_cmd = _event_data_get(data, "ParentCommandLine")

    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    if isinstance(current_dir, str) and current_dir.strip() not in ("", "-"):
        unmapped_extra["current_directory"] = current_dir.strip()
    if isinstance(original_file_name, str) and original_file_name.strip() not in ("", "-"):
        unmapped_extra["original_file_name"] = original_file_name.strip()
    if isinstance(integrity_level, str) and integrity_level.strip() not in ("", "-"):
        unmapped_extra["integrity_level"] = integrity_level.strip()

    actor_str = str(user_raw).strip() if isinstance(user_raw, str) and not _is_placeholder_user(user_raw) else None
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_LAUNCH,
        OCSF_ACTIVITY_ID_LAUNCH,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=actor_str,
        unmapped_extra=unmapped_extra,
    )

    proc: Dict[str, Any] = {}
    if isinstance(image, str) and image.strip() not in ("", "-"):
        proc.update(_process_fields_from_path(image))
    if pid is not None:
        proc["pid"] = pid
    if isinstance(proc_guid, str) and proc_guid.strip() not in ("", "-"):
        proc["uid"] = proc_guid.strip()
    if isinstance(cmd_line, str) and cmd_line.strip() not in ("", "-"):
        proc["cmd_line"] = cmd_line.strip()
    if hashes or (isinstance(company, str) and company.strip() not in ("", "-")):
        fobj = dict(proc.get("file") or {})
        if hashes:
            fobj["hashes"] = hashes
        if isinstance(company, str) and company.strip() not in ("", "-"):
            fobj["company_name"] = company.strip()
        proc["file"] = fobj

    parent_proc: Dict[str, Any] = {}
    if isinstance(parent_image, str) and parent_image.strip() not in ("", "-"):
        parent_proc.update(_process_fields_from_path(parent_image))
    if parent_pid is not None:
        parent_proc["pid"] = parent_pid
    if isinstance(parent_guid, str) and parent_guid.strip() not in ("", "-"):
        parent_proc["uid"] = parent_guid.strip()
    if isinstance(parent_cmd, str) and parent_cmd.strip() not in ("", "-"):
        parent_proc["cmd_line"] = parent_cmd.strip()
    if parent_proc:
        proc["parent_process"] = parent_proc
    if proc:
        doc["process"] = proc

    label = proc.get("name") or image or "unknown"
    doc["message"] = f"Sysmon process created: {label}"
    return doc


def _convert_sysmon_5(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 5 — Process terminated (OCSF 1007 Terminate)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    image = _event_data_get(data, "Image")
    pid = _parse_optional_pid(_event_data_get(data, "ProcessId"))
    proc_guid = _event_data_get(data, "ProcessGuid")
    user_raw = _event_data_get(data, "User")
    actor_str = str(user_raw).strip() if isinstance(user_raw, str) and not _is_placeholder_user(user_raw) else None

    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_TERMINATE,
        OCSF_ACTIVITY_ID_TERMINATE,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=actor_str,
        unmapped_extra=_with_evtx_event_data(_tier1_preserve_data(event)),
    )
    proc: Dict[str, Any] = {}
    if isinstance(image, str) and image.strip() not in ("", "-"):
        proc.update(_process_fields_from_path(image))
    if pid is not None:
        proc["pid"] = pid
    if isinstance(proc_guid, str) and proc_guid.strip() not in ("", "-"):
        proc["uid"] = proc_guid.strip()
    if proc:
        doc["process"] = proc

    label = proc.get("name") or image or "unknown"
    doc["message"] = f"Sysmon process terminated: {label}"
    return doc


def _sysmon_proc_from_fields(
    data: Dict[str, Any],
    *,
    image_key: str = "Image",
    pid_key: str = "ProcessId",
    guid_key: str = "ProcessGuid",
) -> Dict[str, Any]:
    proc: Dict[str, Any] = {}
    image = _event_data_get(data, image_key)
    if isinstance(image, str) and image.strip() not in ("", "-"):
        proc.update(_process_fields_from_path(image))
    pid = _parse_optional_pid(_event_data_get(data, pid_key))
    if pid is not None:
        proc["pid"] = pid
    guid = _event_data_get(data, guid_key)
    if isinstance(guid, str) and guid.strip() not in ("", "-"):
        proc["uid"] = guid.strip()
    return proc


def _sysmon_actor_name(data: Dict[str, Any]) -> Optional[str]:
    user_raw = _event_data_get(data, "User")
    if isinstance(user_raw, str) and not _is_placeholder_user(user_raw):
        return user_raw.strip()
    return None


def _file_obj_from_path(path_value: Any, *, hashes: Optional[list[Dict[str, Any]]] = None, company: Any = None) -> Dict[str, Any]:
    fobj: Dict[str, Any] = {}
    if isinstance(path_value, str) and path_value.strip() not in ("", "-"):
        cleaned = path_value.strip()
        fobj["path"] = cleaned
        fobj["name"] = cleaned.replace("/", "\\").rsplit("\\", 1)[-1] or cleaned
    if hashes:
        fobj["hashes"] = hashes
    if isinstance(company, str) and company.strip() not in ("", "-"):
        fobj["company_name"] = company.strip()
    return fobj


def _convert_sysmon_3(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 3 — Network connection (OCSF 4001 Open)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    initiated_raw = _event_data_get(data, "Initiated")
    is_outbound = str(initiated_raw).strip().lower() in ("true", "1", "yes")
    protocol = _event_data_get(data, "Protocol")
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_NETWORK_ACTIVITY,
        OCSF_TYPE_UID_NETWORK_OPEN,
        OCSF_ACTIVITY_ID_OPEN,
        OCSF_CATEGORY_UID_NETWORK,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=_with_evtx_event_data(_tier1_preserve_data(event)),
    )
    _fill_endpoint(
        doc,
        "src_endpoint",
        ip=_normalize_endpoint_ip(_event_data_get(data, "SourceIp")),
        hostname=_event_data_get(data, "SourceHostname"),
        port=_parse_optional_port(_event_data_get(data, "SourcePort")),
    )
    _fill_endpoint(
        doc,
        "dst_endpoint",
        ip=_normalize_endpoint_ip(_event_data_get(data, "DestinationIp")),
        hostname=_event_data_get(data, "DestinationHostname"),
        port=_parse_optional_port(_event_data_get(data, "DestinationPort")),
    )
    conn_info: Dict[str, Any] = {"direction_id": 2 if is_outbound else 1}
    if isinstance(protocol, str) and protocol.strip() not in ("", "-"):
        conn_info["protocol_name"] = protocol.strip().lower()
    doc["connection_info"] = conn_info
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc["process"] = proc
    dst = (doc.get("dst_endpoint") or {}).get("ip") or (doc.get("dst_endpoint") or {}).get("hostname") or "unknown"
    doc["message"] = f"Sysmon network connection: {proc.get('name', 'unknown')} -> {dst}"
    return doc


def _convert_sysmon_6(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 6 — Driver loaded (OCSF 1007, activity_id 2 matching Sigma driver_load)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    for src_k, dst_k in (("Signed", "signed"), ("Signature", "signature"), ("SignatureStatus", "signature_status")):
        val = _event_data_get(data, src_k)
        if val is not None and str(val).strip() not in ("", "-"):
            unmapped_extra[dst_k] = val
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_TERMINATE,
        OCSF_ACTIVITY_ID_TERMINATE,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )
    doc["activity_name"] = "Driver Load"
    fobj = _file_obj_from_path(
        _event_data_get(data, "ImageLoaded"),
        hashes=_parse_sysmon_hashes(_event_data_get(data, "Hashes")),
    )
    if fobj:
        doc["file"] = fobj
    doc["message"] = f"Sysmon driver loaded: {fobj.get('name', 'unknown')}"
    return doc


def _convert_sysmon_7(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 7 — Image loaded (OCSF 1007 Other / Load)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    for src_k, dst_k in (("Signed", "signed"), ("Signature", "signature"), ("SignatureStatus", "signature_status")):
        val = _event_data_get(data, src_k)
        if val is not None and str(val).strip() not in ("", "-"):
            unmapped_extra[dst_k] = val
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=unmapped_extra,
    )
    doc["activity_name"] = "Load"
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc["process"] = proc
    fobj = _file_obj_from_path(
        _event_data_get(data, "ImageLoaded"),
        hashes=_parse_sysmon_hashes(_event_data_get(data, "Hashes")),
        company=_event_data_get(data, "Company"),
    )
    if fobj:
        doc["file"] = fobj
    doc["message"] = f"Sysmon image loaded: {fobj.get('name', 'unknown')} by {proc.get('name', 'unknown')}"
    return doc


def _convert_sysmon_8(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 8 — CreateRemoteThread (OCSF 1007 Inject)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    for src_k, dst_k in (
        ("StartAddress", "start_address"),
        ("StartModule", "start_module"),
        ("StartFunction", "start_function"),
        ("NewThreadId", "new_thread_id"),
    ):
        val = _event_data_get(data, src_k)
        if val is not None and str(val).strip() not in ("", "-"):
            unmapped_extra[dst_k] = val
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_INJECT,
        OCSF_ACTIVITY_ID_INJECT,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=unmapped_extra,
    )
    src_proc = _sysmon_proc_from_fields(data, image_key="SourceImage", pid_key="SourceProcessId", guid_key="SourceProcessGuid")
    tgt_proc = _sysmon_proc_from_fields(data, image_key="TargetImage", pid_key="TargetProcessId", guid_key="TargetProcessGuid")
    if src_proc:
        doc.setdefault("actor", {})["process"] = src_proc
    if tgt_proc:
        doc["process"] = tgt_proc
    doc["message"] = f"Sysmon remote thread: {src_proc.get('name', 'unknown')} -> {tgt_proc.get('name', 'unknown')}"
    return doc


def _convert_sysmon_10(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 10 — ProcessAccess (OCSF 1007 Other / Access)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    for src_k, dst_k in (
        ("GrantedAccess", "granted_access"),
        ("CallTrace", "call_trace"),
        ("SourceThreadId", "source_thread_id"),
    ):
        val = _event_data_get(data, src_k)
        if val is not None and str(val).strip() not in ("", "-"):
            unmapped_extra[dst_k] = val
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=unmapped_extra,
    )
    doc["activity_name"] = "Access"
    src_proc = _sysmon_proc_from_fields(data, image_key="SourceImage", pid_key="SourceProcessId", guid_key="SourceProcessGuid")
    tgt_proc = _sysmon_proc_from_fields(data, image_key="TargetImage", pid_key="TargetProcessId", guid_key="TargetProcessGuid")
    if src_proc:
        doc.setdefault("actor", {})["process"] = src_proc
    if tgt_proc:
        doc["process"] = tgt_proc
    doc["message"] = f"Sysmon process access: {src_proc.get('name', 'unknown')} -> {tgt_proc.get('name', 'unknown')}"
    return doc


def _convert_sysmon_file_event(
    event: Dict[str, Any],
    *,
    activity_id: int,
    type_uid: int,
    label: str,
) -> Dict[str, Any]:
    """Sysmon Event IDs 11 (Create), 15 (StreamHash/Update), 23/26 (Delete) -> OCSF 1001."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_FILE_ACTIVITY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=_with_evtx_event_data(_tier1_preserve_data(event)),
    )
    fobj = _file_obj_from_path(
        _event_data_get(data, "TargetFilename"),
        hashes=_parse_sysmon_hashes(_event_data_get(data, "Hashes")),
    )
    if fobj:
        doc["file"] = fobj
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc.setdefault("actor", {})["process"] = proc
    doc["message"] = f"Sysmon {label}: {fobj.get('name', 'unknown')}"
    return doc


def _convert_sysmon_11(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_file_event(event, activity_id=OCSF_ACTIVITY_ID_CREATE, type_uid=OCSF_TYPE_UID_FILE_CREATE, label="file created")


def _convert_sysmon_15(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_file_event(event, activity_id=OCSF_ACTIVITY_ID_MODIFY, type_uid=OCSF_TYPE_UID_FILE_UPDATE, label="stream hash created")


def _convert_sysmon_23_26(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_file_event(event, activity_id=OCSF_ACTIVITY_ID_DELETE, type_uid=OCSF_TYPE_UID_FILE_DELETE, label="file deleted")


def _convert_sysmon_registry(event: Dict[str, Any], *, default_activity: int) -> Dict[str, Any]:
    """Sysmon Event IDs 12/13/14 -> OCSF 201001 Windows Registry Activity."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    ev_type = str(_event_data_get(data, "EventType") or "").strip().lower()
    activity_id = default_activity
    if default_activity == OCSF_ACTIVITY_ID_CREATE and "delete" in ev_type:
        activity_id = OCSF_ACTIVITY_ID_DELETE
    type_uid = OCSF_CLASS_UID_WIN_REGISTRY * 100 + activity_id
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_WIN_REGISTRY,
        type_uid,
        activity_id,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=_with_evtx_event_data(_tier1_preserve_data(event)),
    )
    target_obj = _event_data_get(data, "TargetObject")
    details = _event_data_get(data, "Details")
    new_name = _event_data_get(data, "NewName")
    if isinstance(target_obj, str) and target_obj.strip():
        tclean = target_obj.strip()
        if activity_id == OCSF_ACTIVITY_ID_MODIFY or (isinstance(details, str) and details.strip()):
            reg_val: Dict[str, Any] = {"path": tclean}
            if isinstance(details, str) and details.strip():
                reg_val["data"] = details.strip()
            doc["reg_value"] = reg_val
        else:
            reg_key: Dict[str, Any] = {"path": tclean}
            if isinstance(new_name, str) and new_name.strip():
                reg_key["modified_name"] = new_name.strip()
            doc["reg_key"] = reg_key
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc.setdefault("actor", {})["process"] = proc
    doc["message"] = f"Sysmon registry {ev_type or 'event'}: {target_obj or 'unknown'}"
    return doc


def _convert_sysmon_12(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_registry(event, default_activity=OCSF_ACTIVITY_ID_CREATE)


def _convert_sysmon_13(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_registry(event, default_activity=OCSF_ACTIVITY_ID_MODIFY)


def _convert_sysmon_14(event: Dict[str, Any]) -> Dict[str, Any]:
    return _convert_sysmon_registry(event, default_activity=OCSF_ACTIVITY_ID_RENAME)


def _convert_sysmon_22(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 22 — DNS Query (OCSF 4003 Query)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    qstatus = _event_data_get(data, "QueryStatus")
    qresults = _event_data_get(data, "QueryResults")
    if qstatus is not None and str(qstatus).strip() not in ("", "-"):
        unmapped_extra["query_status"] = str(qstatus).strip()
    if isinstance(qresults, str) and qresults.strip() not in ("", "-"):
        unmapped_extra["query_results"] = qresults.strip()
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_DNS_ACTIVITY,
        OCSF_TYPE_UID_DNS_QUERY,
        OCSF_ACTIVITY_ID_QUERY,
        OCSF_CATEGORY_UID_NETWORK,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=unmapped_extra,
    )
    qname = _event_data_get(data, "QueryName")
    if isinstance(qname, str) and qname.strip() not in ("", "-"):
        doc["query"] = {"hostname": qname.strip()}
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc["process"] = proc
    doc["message"] = f"Sysmon DNS query: {qname or 'unknown'}"
    return doc


def _convert_sysmon_25(event: Dict[str, Any]) -> Dict[str, Any]:
    """Sysmon Event ID 25 — Process tampering (OCSF 1007 Inject/Tamper)."""
    data = _event_data(event)
    time_ms = _evtx_time_to_unix_ms(event)
    unmapped_extra = _with_evtx_event_data(_tier1_preserve_data(event))
    tamper_type = _event_data_get(data, "Type")
    if isinstance(tamper_type, str) and tamper_type.strip() not in ("", "-"):
        unmapped_extra["tamper_type"] = tamper_type.strip()
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_PROCESS_ACTIVITY,
        OCSF_TYPE_UID_PROCESS_INJECT,
        OCSF_ACTIVITY_ID_INJECT,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=_sysmon_actor_name(data),
        unmapped_extra=unmapped_extra,
    )
    proc = _sysmon_proc_from_fields(data)
    if proc:
        doc["process"] = proc
    doc["message"] = f"Sysmon process tampering ({tamper_type or 'unknown'}): {proc.get('name', 'unknown')}"
    return doc


# ---------- Generic fallback (unknown channel/event_id) ----------
def _generic_evtx_envelope(event: Dict[str, Any]) -> Dict[str, Any]:
    """Convert any event to generic OCSF envelope.

    Full raw event is stored in top-level ``evtx_raw`` (not indexed) so Elasticsearch
    does not dynamically map inconsistent EventData fields under ``unmapped``.
    EventData/UserData are also preserved in ``unmapped.evtx_event_data`` so the
    universal baseline (and promote) can fill first-class OCSF identity fields.
    """
    time_ms = _evtx_time_to_unix_ms(event)
    channel = event.get("Event", {}).get("System", {}).get("Channel")
    ev_id = _event_id(event)
    unmapped_extra = {
        "channel": channel,
        "event_id": ev_id,
        "evtx_event_data": _tier1_preserve_data(event),
    }
    doc = _base_ocsf(
        event,
        time_ms,
        OCSF_CLASS_UID_EVENT_LOG_ACTIVITY,
        OCSF_TYPE_UID_EVENT_LOG_OTHER,
        OCSF_ACTIVITY_ID_OTHER,
        OCSF_CATEGORY_UID_SYSTEM_ACTIVITY,
        actor_name=None,
        unmapped_extra=unmapped_extra,
    )
    doc["evtx_raw"] = event
    return doc


# ---------- Dispatcher ----------
# Key: (normalized_channel, event_id). Channel normalized to lowercase.
_TS_LSM = _normalize_channel("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")
_TS_RCM = _normalize_channel("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational")
_TS_RDP_CLIENT = _normalize_channel(
    "Microsoft-Windows-TerminalServices-RDPClient/Operational"
)
_PS_CLASSIC = _normalize_channel("Windows PowerShell")
_PS_OP = _normalize_channel("Microsoft-Windows-PowerShell/Operational")
_DEFENDER = _normalize_channel("Microsoft-Windows-Windows Defender/Operational")
_SYSMON = _normalize_channel("Microsoft-Windows-Sysmon/Operational")

_EVTX_CONVERTERS: Dict[tuple[str, int], Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    (_SECURITY, 4688): _convert_4688,
    (_SECURITY, 4689): _convert_4689,
    (_SYSMON, 1): _convert_sysmon_1,
    (_SYSMON, 3): _convert_sysmon_3,
    (_SYSMON, 5): _convert_sysmon_5,
    (_SYSMON, 6): _convert_sysmon_6,
    (_SYSMON, 7): _convert_sysmon_7,
    (_SYSMON, 8): _convert_sysmon_8,
    (_SYSMON, 10): _convert_sysmon_10,
    (_SYSMON, 11): _convert_sysmon_11,
    (_SYSMON, 12): _convert_sysmon_12,
    (_SYSMON, 13): _convert_sysmon_13,
    (_SYSMON, 14): _convert_sysmon_14,
    (_SYSMON, 15): _convert_sysmon_15,
    (_SYSMON, 22): _convert_sysmon_22,
    (_SYSMON, 23): _convert_sysmon_23_26,
    (_SYSMON, 25): _convert_sysmon_25,
    (_SYSMON, 26): _convert_sysmon_23_26,
    (_SECURITY, 4624): _convert_4624,
    (_SECURITY, 4625): _convert_4625,
    (_SECURITY, 4627): _convert_4627,
    (_SECURITY, 4634): _convert_4634,
    (_SECURITY, 4647): _convert_4647,
    (_SECURITY, 4648): _convert_4648,
    (_SECURITY, 4672): _convert_4672,
    (_SECURITY, 4798): _convert_4798,
    (_SECURITY, 5379): _convert_5379,
    (_SECURITY, 4697): _convert_4697,
    (_SECURITY, 4946): _convert_firewall_policy_change,
    (_SECURITY, 4947): _convert_firewall_policy_change,
    (_SECURITY, 4948): _convert_firewall_policy_change,
    (_SECURITY, 4950): _convert_firewall_policy_change,
    (_SECURITY, 4954): _convert_firewall_policy_change,
    (_SECURITY, 4956): _convert_firewall_policy_change,
    (_SECURITY, 4957): _convert_firewall_policy_change,
    (_SECURITY, 4958): _convert_firewall_policy_change,
    (_SECURITY, 1100): _convert_1100,
    (_SECURITY, 1102): _convert_1102,
    (_SYSTEM, 104): _convert_104,
    (_SYSTEM, 7045): _convert_7045,
    (_TS_LSM, 1149): _convert_1149,
    (_TS_RCM, 1149): _convert_1149,
    (_TS_LSM, 21): _convert_21,
    (_TS_LSM, 22): _convert_22,
    (_TS_LSM, 23): _convert_23,
    (_TS_LSM, 24): _convert_24,
    (_TS_LSM, 25): _convert_25,
    (_TS_LSM, 40): _convert_40,
    (_TS_RDP_CLIENT, 1024): _convert_rdp_client_1024,
    (_TS_RDP_CLIENT, 1025): _convert_rdp_client_1025,
    (_PS_CLASSIC, 400): _convert_400,
    (_PS_CLASSIC, 403): _convert_403,
    (_PS_CLASSIC, 600): _convert_600,
    (_PS_OP, 4103): _convert_4103,
    (_PS_OP, 4104): _convert_4104,
    (_DEFENDER, 1116): _convert_1116,
    (_DEFENDER, 1117): _convert_1117,
}


def get_event_data_index_names() -> list[str]:
    """
    Return Security 4624 EventData.Data[] field names in index order (see NAMES_4624_DATA_ORDER).
    Other (channel, event_id) pairs use _data_list_name_order in code.
    """
    return list(NAMES_4624_DATA_ORDER)


def evtx_to_ocsf(event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert a single fe-evtx JSON event to OCSF.

    Dispatch by (channel, event_id). Unknown events get generic envelope with
    full raw event in evtx_raw (stored, not indexed). After the specialized or
    generic converter, ``_apply_evtx_baseline_ocsf`` fills Host-profile gaps
    (device, actor/user, session, process, endpoints) without overwriting
    converter-set fields. Returns one OCSF document (never None).
    """
    is_recovered = False
    if isinstance(event, dict) and event.get("_fe_recovered") is True:
        is_recovered = True
        event = {k: v for k, v in event.items() if k != "_fe_recovered"}
    channel = _channel(event)
    ev_id = _event_id(event)
    if ev_id is None:
        doc = _generic_evtx_envelope(event)
    else:
        key = (channel, ev_id)
        converter = _EVTX_CONVERTERS.get(key)
        doc = converter(event) if converter else _generic_evtx_envelope(event)
    _apply_evtx_baseline_ocsf(doc, event)
    if is_recovered:
        doc.setdefault("unmapped", {})["evtx_recovered"] = True
    return doc
