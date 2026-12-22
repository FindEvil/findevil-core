"""Fetch AppCompatCache value bytes from a SYSTEM hive.

One small surface so #358 can swap the hive reader without touching the
decoder. Production uses an open YARP hive (``find_key``); unit tests use
:class:`FakeSystemHive`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, List, Optional, Protocol

_CONTROL_SET_RE = re.compile(r"^ControlSet\d+$", re.IGNORECASE)
_APPCOMPAT_VALUE = "AppCompatCache"
_APPCOMPAT_REL = r"Control\Session Manager\AppCompatCache"


@dataclass(frozen=True)
class AppCompatCacheValue:
    """One AppCompatCache REG_BINARY value from a ControlSet."""

    control_set: str
    is_current_control_set: bool
    data: bytes


class SystemHiveAccess(Protocol):
    """Minimal hive ops needed to fetch AppCompatCache values."""

    def list_control_sets(self) -> Iterable[str]:
        """Yield ControlSetNNN names present under the hive root."""

    def current_control_set(self) -> Optional[str]:
        """Return ``ControlSetNNN`` for ``Select\\Current``, or None."""

    def read_appcompat_cache(self, control_set: str) -> Optional[bytes]:
        """Return raw AppCompatCache value bytes, or None if missing."""


def fetch_appcompat_cache_values(hive: SystemHiveAccess) -> List[AppCompatCacheValue]:
    """Read AppCompatCache for every ControlSet present.

    Missing values are skipped (no counter bump here — the caller decides).
    """
    current = hive.current_control_set()
    current_cf = current.casefold() if current else None
    out: List[AppCompatCacheValue] = []
    for name in hive.list_control_sets():
        raw = hive.read_appcompat_cache(name)
        if raw is None:
            continue
        out.append(
            AppCompatCacheValue(
                control_set=name,
                is_current_control_set=bool(current_cf and name.casefold() == current_cf),
                data=bytes(raw),
            )
        )
    return out


class FakeSystemHive:
    """In-memory SYSTEM hive for wiring tests (independent of the decoder)."""

    def __init__(
        self,
        *,
        control_sets: Optional[dict[str, bytes]] = None,
        current: Optional[int] = 1,
    ) -> None:
        self._control_sets = dict(control_sets or {})
        self._current = current

    def list_control_sets(self) -> Iterable[str]:
        return sorted(self._control_sets.keys())

    def current_control_set(self) -> Optional[str]:
        if self._current is None:
            return None
        return f"ControlSet{int(self._current):03d}"

    def read_appcompat_cache(self, control_set: str) -> Optional[bytes]:
        for name, data in self._control_sets.items():
            if name.casefold() == control_set.casefold():
                return data
        return None


class YarpSystemHiveAdapter:
    """Adapt an open YARP SYSTEM hive to :class:`SystemHiveAccess`."""

    def __init__(self, hive: Any) -> None:
        self._hive = hive

    def list_control_sets(self) -> Iterable[str]:
        names: List[str] = []
        try:
            root = self._hive.root_key()
        except Exception:
            return names
        if root is None:
            return names
        try:
            subkeys = list(root.subkeys())
        except Exception:
            return names
        for sk in subkeys:
            try:
                name = sk.name() or ""
            except Exception:
                continue
            if _CONTROL_SET_RE.match(name):
                names.append(name)
        names.sort()
        return names

    def current_control_set(self) -> Optional[str]:
        try:
            sel = self._hive.find_key("Select")
        except Exception:
            return None
        if sel is None:
            return None
        current_num: Optional[int] = None
        try:
            values = list(sel.values())
        except Exception:
            return None
        for value in values:
            try:
                name = value.name() or ""
            except Exception:
                continue
            if name.casefold() != "current":
                continue
            try:
                data = value.data()
            except Exception:
                return None
            try:
                current_num = int(data)
            except (TypeError, ValueError):
                return None
            break
        if current_num is None:
            return None
        return f"ControlSet{current_num:03d}"

    def read_appcompat_cache(self, control_set: str) -> Optional[bytes]:
        path = rf"{control_set}\{_APPCOMPAT_REL}"
        try:
            key = self._hive.find_key(path)
        except Exception:
            return None
        if key is None:
            return None
        try:
            values = list(key.values())
        except Exception:
            return None
        for value in values:
            try:
                name = value.name() or ""
            except Exception:
                continue
            if name.casefold() != _APPCOMPAT_VALUE.casefold():
                continue
            try:
                data = value.data()
            except Exception:
                return None
            if isinstance(data, (bytes, bytearray, memoryview)):
                return bytes(data)
            return None
        return None


def adapt_system_hive(hive: Any) -> SystemHiveAccess:
    """Wrap a YARP hive or pass through an object that already matches the protocol."""
    if hasattr(hive, "list_control_sets") and hasattr(hive, "read_appcompat_cache"):
        return hive  # type: ignore[return-value]
    return YarpSystemHiveAdapter(hive)
