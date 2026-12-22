"""Extract allowlisted loaded-module rows from MemProcFS (#519).

Uses ``process.module_list()`` per process. Never reads module bytes, raw
strings, or page contents.
"""

from __future__ import annotations

from typing import Any, Iterable

from processor.memory_engine.allowlist import assert_module_allowlisted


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


def _attr(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name)
    except Exception:
        return None


def extract_module_row(module: Any, *, pid: int) -> dict[str, Any] | None:
    """Return one flat module row from a MemProcFS module object or dict."""
    assert_module_allowlisted("module")
    if isinstance(module, dict):
        path = _safe_str(module.get("path") or module.get("fullname") or module.get("name"))
        base = _safe_int(module.get("base") or module.get("vaBase") or module.get("base_address"))
        size = _safe_int(
            module.get("size") or module.get("image_size") or module.get("cbImageSize")
        )
        name = _safe_str(module.get("name"))
        if path is None and name is None:
            return None
        if base is None:
            return None
        return {
            "pid": pid,
            "path": path or name,
            "name": name,
            "base": base,
            "size": size,
        }

    name = _safe_str(_attr(module, "name"))
    path = _safe_str(_attr(module, "fullname")) or name
    base = _safe_int(_attr(module, "base"))
    size = _safe_int(_attr(module, "image_size"))
    if path is None or base is None:
        return None
    return {
        "pid": pid,
        "path": path,
        "name": name,
        "base": base,
        "size": size,
    }


def extract_module_rows_for_process(proc: Any) -> list[dict[str, Any]]:
    """Extract module rows for one MemProcFS process object or synthetic dict."""
    assert_module_allowlisted("module")
    if isinstance(proc, dict):
        pid = _safe_int(proc.get("pid"))
        if pid is None:
            return []
        modules = proc.get("modules") or []
        rows: list[dict[str, Any]] = []
        for mod in modules:
            row = extract_module_row(mod, pid=pid)
            if row is not None:
                rows.append(row)
        return rows

    pid = _safe_int(_attr(proc, "pid"))
    if pid is None:
        return []
    try:
        modules = proc.module_list()
    except Exception:
        return []
    rows = []
    for mod in modules or []:
        row = extract_module_row(mod, pid=pid)
        if row is not None:
            rows.append(row)
    return rows


def extract_module_rows(processes: Iterable[Any]) -> list[dict[str, Any]]:
    """Extract module rows across processes; skip incomplete objects."""
    assert_module_allowlisted("module")
    rows: list[dict[str, Any]] = []
    for proc in processes:
        rows.extend(extract_module_rows_for_process(proc))
    return rows
