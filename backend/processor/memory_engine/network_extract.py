"""Extract allowlisted network connection rows from MemProcFS (#519).

Uses ``vmm.maps.net()`` (TCP endpoint table). Never reads raw strings or
page contents. Credential extraction stays out of scope.
"""

from __future__ import annotations

from typing import Any, Iterable

from processor.memory_engine.allowlist import assert_module_allowlisted
from processor.memory_engine.process_extract import filetime_to_unix_ms

# Windows MIB_TCP_STATE values → display names (MemProcFS ``state`` integer).
_TCP_STATE_NAMES: dict[int, str] = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

# MemProcFS Map_GetNet is the Windows TCP endpoint table.
_DEFAULT_PROTO = "tcp"


def _safe_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _safe_int(value: Any) -> int | None:
    try:
        if value is None:
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def tcp_state_name(state: Any) -> str | None:
    """Return a TCP state label for a MemProcFS / MIB state integer."""
    code = _safe_int(state)
    if code is None:
        return _safe_str(state)
    return _TCP_STATE_NAMES.get(code, f"STATE_{code}")


def extract_network_row(entry: Any) -> dict[str, Any] | None:
    """Return one flat network row from a MemProcFS ``maps.net()`` dict."""
    assert_module_allowlisted("network")
    if not isinstance(entry, dict):
        return None
    pid = _safe_int(entry.get("pid"))
    if pid is None:
        return None

    state_raw = entry.get("state")
    state = tcp_state_name(state_raw)
    proto = _safe_str(entry.get("proto") or entry.get("protocol")) or _DEFAULT_PROTO
    local_ip = _safe_str(entry.get("src-ip") or entry.get("local_ip") or entry.get("src_ip"))
    remote_ip = _safe_str(entry.get("dst-ip") or entry.get("remote_ip") or entry.get("dst_ip"))
    local_port = _safe_int(
        entry.get("src-port") or entry.get("local_port") or entry.get("src_port")
    )
    remote_port = _safe_int(
        entry.get("dst-port") or entry.get("remote_port") or entry.get("dst_port")
    )

    time_ms = entry.get("time_ms")
    if time_ms is None:
        time_ms = filetime_to_unix_ms(entry.get("time") or entry.get("ftTime"))
    else:
        time_ms = _safe_int(time_ms)

    return {
        "pid": pid,
        "proto": proto.lower(),
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "state": state,
        "state_code": _safe_int(state_raw),
        "time_ms": time_ms,
    }


def extract_network_rows(entries: Iterable[Any]) -> list[dict[str, Any]]:
    """Extract network rows; skip incomplete objects."""
    assert_module_allowlisted("network")
    rows: list[dict[str, Any]] = []
    for entry in entries:
        row = extract_network_row(entry)
        if row is not None:
            rows.append(row)
    return rows


def extract_network_rows_from_vmm(vmm: Any) -> list[dict[str, Any]]:
    """Read ``vmm.maps.net()`` and return flat network rows."""
    assert_module_allowlisted("network")
    maps = getattr(vmm, "maps", None)
    if maps is None:
        return []
    try:
        entries = maps.net()
    except Exception:
        return []
    return extract_network_rows(entries or [])
