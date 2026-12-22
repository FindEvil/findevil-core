"""Extract allowlisted suspicious-sign rows from MemProcFS FindEvil (#520).

Engine source: forensic ``/forensic/findevil/findevil.txt`` (MemProcFS FindEvil).
Only injected / unbacked executable memory and hidden/unlinked process signs
are kept. Yara (``YR_*``), credentials, raw strings, and page contents stay out.
"""

from __future__ import annotations

import re
import time
from typing import Any, Callable, Iterable

from processor.memory_engine.allowlist import assert_module_allowlisted

# Spec / ADR 0016: injected, unbacked executable memory, hidden/unlinked process.
SUSPICIOUS_SIGN_TYPES: frozenset[str] = frozenset(
    {
        "PE_INJECT",
        "PRIVATE_RWX",
        "PRIVATE_RX",
        "NOIMAGE_RWX",
        "NOIMAGE_RX",
        "PROC_NOLINK",
        "PE_NOLINK",
        "PEB_BAD_LDR",
    }
)

# MemProcFS Vmm.get_config / set_config option for forensic mode [0-4].
VMMDLL_OPT_FORENSIC_MODE = 0x2000020100000000

# Startup argv enabling in-memory forensic SQLITE (FindEvil runs after init).
MEMPROCFS_FORENSIC_ARGV: tuple[str, ...] = ("-forensic", "1")

_FINDEVIL_VFS_PATH = "/forensic/findevil/findevil.txt"
_PROGRESS_VFS_PATH = "/forensic/progress_percent.txt"

# Header: ``%04x%7i %-15s%-15s %016llx %s``
_FINDEVIL_LINE_RE = re.compile(
    r"^([0-9a-fA-F]{4})\s+(\d+)\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]{1,16})\s*(.*)$"
)

_DETAIL_MAX_LEN = 200
_DEFAULT_FORENSIC_WAIT_SECONDS = 600
_READ_CHUNK = 1_048_576
_READ_MAX_BYTES = 8 * 1_048_576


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


def _truncate_detail(text: str | None) -> str | None:
    if text is None:
        return None
    cleaned = " ".join(text.split())
    if not cleaned:
        return None
    if len(cleaned) > _DETAIL_MAX_LEN:
        return cleaned[:_DETAIL_MAX_LEN]
    return cleaned


def is_suspicious_sign_type(sign_type: str | None) -> bool:
    """True when *sign_type* is in the v1 suspicious allowlist (not YR_*)."""
    key = (sign_type or "").strip().upper()
    if not key or key.startswith("YR_"):
        return False
    return key in SUSPICIOUS_SIGN_TYPES


def extract_suspicious_row(entry: Any) -> dict[str, Any] | None:
    """Return one flat suspicious row from a FindEvil dict or synthetic mapping."""
    assert_module_allowlisted("suspicious")
    if not isinstance(entry, dict):
        return None
    pid = _safe_int(entry.get("pid"))
    if pid is None:
        return None
    sign_type = _safe_str(entry.get("sign_type") or entry.get("type") or entry.get("uszType"))
    if not is_suspicious_sign_type(sign_type):
        return None
    sign_type = sign_type.upper()  # type: ignore[union-attr]

    va_raw = entry.get("virtual_address")
    if va_raw is None:
        va_raw = entry.get("address") or entry.get("va")
    virtual_address: int | None
    if isinstance(va_raw, str):
        text = va_raw.strip().lower().removeprefix("0x")
        try:
            virtual_address = int(text, 16) if text else None
        except ValueError:
            virtual_address = None
    else:
        virtual_address = _safe_int(va_raw)

    time_ms = entry.get("time_ms")
    if time_ms is not None:
        time_ms = _safe_int(time_ms)

    return {
        "pid": pid,
        "process_name": _safe_str(entry.get("process_name") or entry.get("name")),
        "sign_type": sign_type,
        "virtual_address": virtual_address,
        "detail": _truncate_detail(_safe_str(entry.get("detail") or entry.get("description"))),
        "time_ms": time_ms,
    }


def parse_findevil_text(text: str | bytes | None) -> list[dict[str, Any]]:
    """Parse MemProcFS ``findevil.txt`` body into flat suspicious rows."""
    assert_module_allowlisted("suspicious")
    if text is None:
        return []
    if isinstance(text, bytes):
        body = text.decode("utf-8", errors="replace")
    else:
        body = str(text)
    rows: list[dict[str, Any]] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or set(line) <= {"=", "-", " "}:
            continue
        if line.upper().startswith("PID") and "TYPE" in line.upper():
            continue
        match = _FINDEVIL_LINE_RE.match(line)
        if not match:
            continue
        _idx, pid_s, proc_name, sign_type, va_hex, detail = match.groups()
        row = extract_suspicious_row(
            {
                "pid": int(pid_s),
                "process_name": proc_name,
                "sign_type": sign_type,
                "virtual_address": va_hex,
                "detail": detail,
            }
        )
        if row is not None:
            rows.append(row)
    return rows


def extract_suspicious_rows(entries: Iterable[Any]) -> list[dict[str, Any]]:
    """Extract suspicious rows from dict-like entries; skip incomplete objects."""
    assert_module_allowlisted("suspicious")
    rows: list[dict[str, Any]] = []
    for entry in entries:
        row = extract_suspicious_row(entry)
        if row is not None:
            rows.append(row)
    return rows


def _vfs_read_all(vmm: Any, path: str, *, max_bytes: int = _READ_MAX_BYTES) -> bytes:
    vfs = getattr(vmm, "vfs", None)
    if vfs is None:
        return b""
    chunks: list[bytes] = []
    offset = 0
    while offset < max_bytes:
        try:
            chunk = vfs.read(path, min(_READ_CHUNK, max_bytes - offset), offset)
        except Exception:
            break
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk_b = chunk.encode("utf-8", errors="replace")
        else:
            chunk_b = bytes(chunk)
        chunks.append(chunk_b)
        if len(chunk_b) < _READ_CHUNK:
            break
        offset += len(chunk_b)
    return b"".join(chunks)


def wait_forensic_complete(
    vmm: Any,
    *,
    heartbeat: Callable[[], None] | None = None,
    timeout_seconds: int = _DEFAULT_FORENSIC_WAIT_SECONDS,
) -> bool:
    """Poll ``/forensic/progress_percent.txt`` until 100% or timeout.

    Returns True when progress reports >= 100. False on timeout / missing VFS.
    Does not raise — callers treat incomplete forensic as empty suspicious rows.
    """
    deadline = time.monotonic() + max(1, int(timeout_seconds))
    while time.monotonic() < deadline:
        if heartbeat:
            heartbeat()
        raw = _vfs_read_all(vmm, _PROGRESS_VFS_PATH, max_bytes=64)
        text = raw.decode("utf-8", errors="replace").strip()
        digits = "".join(ch for ch in text if ch.isdigit())
        if digits:
            try:
                if int(digits) >= 100:
                    return True
            except ValueError:
                pass
        time.sleep(0.5)
    return False


def extract_suspicious_rows_from_vmm(
    vmm: Any,
    *,
    heartbeat: Callable[[], None] | None = None,
    forensic_wait_seconds: int = _DEFAULT_FORENSIC_WAIT_SECONDS,
) -> list[dict[str, Any]]:
    """Wait for forensic FindEvil, then parse ``findevil.txt`` into rows."""
    assert_module_allowlisted("suspicious")
    wait_forensic_complete(
        vmm,
        heartbeat=heartbeat,
        timeout_seconds=forensic_wait_seconds,
    )
    if heartbeat:
        heartbeat()
    raw = _vfs_read_all(vmm, _FINDEVIL_VFS_PATH)
    if not raw:
        return []
    return parse_findevil_text(raw)
