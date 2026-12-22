"""High-signal EVTX gate for detection autorun enqueue."""

from __future__ import annotations

import re
from urllib.parse import unquote

# Filename / path fragments that warrant autorun (case-insensitive).
_HIGH_SIGNAL_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"Security\.evtx",
        r"System\.evtx",
        r"Microsoft-Windows-PowerShell%4Operational",
        r"Microsoft-Windows-PowerShell/Operational",
        r"Windows PowerShell\.evtx",
        r"Microsoft-Windows-Sysmon%4Operational",
        r"Microsoft-Windows-Sysmon/Operational",
        r"Microsoft-Windows-TaskScheduler%4Operational",
        r"Microsoft-Windows-TaskScheduler/Operational",
        r"Microsoft-Windows-WMI-Activity%4Operational",
        r"Microsoft-Windows-WMI-Activity/Operational",
        r"Microsoft-Windows-Windows Defender%4Operational",
        r"Microsoft-Windows-Windows Defender/Operational",
        r"Microsoft-Windows-Windows Defender%4WHC",
        r"Microsoft-Windows-Bits-Client%4Operational",
        r"Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational",
        r"Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational",
        r"Microsoft-Windows-RemoteDesktopServices",
    )
)

_SYSMON_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"Microsoft-Windows-Sysmon%4Operational",
        r"Microsoft-Windows-Sysmon/Operational",
        r"Sysmon\.evtx",
    )
)


def _normalize_path(file_path: str | None) -> str:
    if not file_path:
        return ""
    return unquote(str(file_path).replace("\\", "/"))


def is_high_signal_evtx_path(file_path: str | None) -> bool:
    """True when this EVTX should enqueue detection autorun."""
    path = _normalize_path(file_path)
    if not path:
        return False
    return any(p.search(path) for p in _HIGH_SIGNAL_PATTERNS)


def is_sysmon_evtx_path(file_path: str | None) -> bool:
    """True when this EVTX is Sysmon Operational (gates Sysmon Hayabusa rules)."""
    path = _normalize_path(file_path)
    if not path:
        return False
    return any(p.search(path) for p in _SYSMON_PATTERNS)
