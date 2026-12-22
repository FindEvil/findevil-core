"""Extract allowlisted process rows from MemProcFS process objects (#518).

Maps the ``process`` kind. Network / module / suspicious extractors live in
sibling modules. Never reads raw strings or page contents.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from processor.memory_engine.allowlist import assert_module_allowlisted
from processor.memory_engine.constants import FILETIME_UNIX_EPOCH

# Same usable window as MpEngineDb FILETIME handling (ADR / OCSF schema).
_MIN_UNIX_MS = int(datetime(1980, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)
_MAX_UNIX_MS = int(datetime(2107, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)


def filetime_to_unix_ms(filetime: Any) -> int | None:
    """Convert a Windows FILETIME integer to Unix milliseconds, or None.

    Rejects 0 / garbage values (common offline without symbols) that fall
    outside 1980–2107 UTC.
    """
    try:
        ft = int(filetime)
    except (TypeError, ValueError):
        return None
    if ft <= 0 or ft < FILETIME_UNIX_EPOCH:
        return None
    ms = (ft - FILETIME_UNIX_EPOCH) // 10_000
    if ms < _MIN_UNIX_MS or ms > _MAX_UNIX_MS:
        return None
    return ms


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


def _attr(proc: Any, name: str) -> Any:
    try:
        return getattr(proc, name)
    except Exception:
        return None


def _process_times(proc: Any) -> tuple[int | None, int | None]:
    """Best-effort create/exit times from thread FILETIMEs (earliest create)."""
    maps = _attr(proc, "maps")
    if maps is None:
        return None, None
    try:
        threads = maps.thread()
    except Exception:
        return None, None
    creates: list[int] = []
    exits: list[int] = []
    for thread in threads or []:
        if not isinstance(thread, dict):
            continue
        create_ms = filetime_to_unix_ms(thread.get("time-create"))
        if create_ms is not None:
            creates.append(create_ms)
        exit_ms = filetime_to_unix_ms(thread.get("time-exit"))
        if exit_ms is not None:
            exits.append(exit_ms)
    create_time = min(creates) if creates else None
    exit_time = max(exits) if exits else None
    return create_time, exit_time


def extract_process_row(proc: Any) -> dict[str, Any] | None:
    """Return one flat process row from a MemProcFS process object or dict."""
    assert_module_allowlisted("process")
    if isinstance(proc, dict):
        pid = _safe_int(proc.get("pid"))
        name = _safe_str(proc.get("name"))
        if pid is None or not name:
            return None
        create_ms = proc.get("create_time_ms")
        exit_ms = proc.get("exit_time_ms")
        if create_ms is None and "time-create" in proc:
            create_ms = filetime_to_unix_ms(proc.get("time-create"))
        if exit_ms is None and "time-exit" in proc:
            exit_ms = filetime_to_unix_ms(proc.get("time-exit"))
        return {
            "pid": pid,
            "ppid": _safe_int(proc.get("ppid")),
            "name": name,
            "path": _safe_str(proc.get("path") or proc.get("pathuser")),
            "command_line": _safe_str(proc.get("command_line") or proc.get("cmdline")),
            "user_sid": _safe_str(proc.get("user_sid") or proc.get("sid")),
            "create_time_ms": _safe_int(create_ms),
            "exit_time_ms": _safe_int(exit_ms),
        }

    pid = _safe_int(_attr(proc, "pid"))
    name = _safe_str(_attr(proc, "name"))
    if pid is None or not name:
        return None
    create_ms, exit_ms = _process_times(proc)
    return {
        "pid": pid,
        "ppid": _safe_int(_attr(proc, "ppid")),
        "name": name,
        "path": _safe_str(_attr(proc, "pathuser")),
        "command_line": _safe_str(_attr(proc, "cmdline")),
        "user_sid": _safe_str(_attr(proc, "sid")),
        "create_time_ms": create_ms,
        "exit_time_ms": exit_ms,
    }


def extract_process_rows(processes: Iterable[Any]) -> list[dict[str, Any]]:
    """Extract process rows; skip incomplete objects."""
    assert_module_allowlisted("process")
    rows: list[dict[str, Any]] = []
    for proc in processes:
        row = extract_process_row(proc)
        if row is not None:
            rows.append(row)
    return rows


def read_os_build(vmm: Any) -> str | None:
    """Return the Windows build number from ``vmm.kernel.build`` when present."""
    try:
        kernel = getattr(vmm, "kernel", None)
        if kernel is None:
            return None
        build = getattr(kernel, "build", None)
        if build is None:
            return None
        return str(int(build))
    except Exception:
        return None
