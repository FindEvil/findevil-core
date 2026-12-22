"""Hive-access interface for the Amcache decoder.

The decoder depends only on this small surface so unit tests can use an
in-memory fake hive built from published layouts, while production uses a
YARP adapter over the already-open Amcache.hve handle.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple


class HiveAccess(Protocol):
    """Minimal hive operations needed to walk Amcache keys."""

    def open_key(self, path: str) -> Optional[Any]:
        """Open a key by absolute path (``Root\\...``). Return None if missing."""

    def list_subkeys(self, key: Any) -> Iterable[Tuple[str, Any]]:
        """Yield ``(name, subkey)`` for immediate children of ``key``."""

    def read_values(self, key: Any) -> Mapping[str, Any]:
        """Return a name→data mapping for named values on ``key``."""

    def key_last_write(self, key: Any) -> Optional[datetime]:
        """Return the key last-write time as aware UTC datetime, if available."""

    def key_path(self, key: Any) -> str:
        """Return the absolute key path string."""


@dataclass
class FakeKey:
    """In-memory registry key used by :class:`FakeHive`."""

    name: str
    path: str
    values: Dict[str, Any] = field(default_factory=dict)
    subkeys: Dict[str, "FakeKey"] = field(default_factory=dict)
    last_write: Optional[datetime] = None


class FakeHive:
    """In-memory hive implementing :class:`HiveAccess`.

    Independent of the decoder: callers build keys/values from published
    Amcache layouts, then pass the hive to ``decode_amcache``.
    """

    def __init__(self) -> None:
        self.root = FakeKey(name="Root", path="Root", last_write=_utc(2019, 1, 1))

    def ensure_key(
        self,
        path: str,
        *,
        last_write: Optional[datetime] = None,
        values: Optional[Mapping[str, Any]] = None,
    ) -> FakeKey:
        """Create ``path`` (and parents) under Root; set values / last_write."""
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        if not parts or parts[0].lower() != "root":
            raise ValueError(f"FakeHive paths must start with Root: {path!r}")
        node = self.root
        built: List[str] = ["Root"]
        for name in parts[1:]:
            built.append(name)
            child = node.subkeys.get(name)
            if child is None:
                child = FakeKey(name=name, path="\\".join(built))
                node.subkeys[name] = child
            node = child
        if last_write is not None:
            node.last_write = last_write
        if values:
            node.values.update(values)
        return node

    def open_key(self, path: str) -> Optional[FakeKey]:
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        if not parts or parts[0].lower() != "root":
            return None
        node: FakeKey = self.root
        for name in parts[1:]:
            child = node.subkeys.get(name)
            if child is None:
                # Case-insensitive fallback for fake fixtures.
                match = next(
                    (v for k, v in node.subkeys.items() if k.lower() == name.lower()),
                    None,
                )
                if match is None:
                    return None
                child = match
            node = child
        return node

    def list_subkeys(self, key: FakeKey) -> Iterable[Tuple[str, FakeKey]]:
        return list(key.subkeys.items())

    def read_values(self, key: FakeKey) -> Mapping[str, Any]:
        return dict(key.values)

    def key_last_write(self, key: FakeKey) -> Optional[datetime]:
        lw = key.last_write
        if lw is None:
            return None
        if lw.tzinfo is None:
            return lw.replace(tzinfo=timezone.utc)
        return lw.astimezone(timezone.utc)

    def key_path(self, key: FakeKey) -> str:
        return key.path


class YarpHiveAdapter:
    """Adapt an open YARP hive (or key-like object with ``find_key``) to HiveAccess."""

    def __init__(self, hive: Any) -> None:
        self._hive = hive

    def open_key(self, path: str) -> Optional[Any]:
        cleaned = path.replace("/", "\\").lstrip("\\")
        try:
            key = self._hive.find_key(cleaned)
        except Exception:
            return None
        return key

    def list_subkeys(self, key: Any) -> Iterable[Tuple[str, Any]]:
        try:
            subkeys = list(key.subkeys())
        except Exception:
            return []
        out: List[Tuple[str, Any]] = []
        for sk in subkeys:
            try:
                name = sk.name()
            except Exception:
                continue
            out.append((name, sk))
        return out

    def read_values(self, key: Any) -> Mapping[str, Any]:
        result: Dict[str, Any] = {}
        try:
            values = list(key.values())
        except Exception:
            return result
        for value in values:
            try:
                name = value.name() or ""
            except Exception:
                continue
            try:
                data = value.data()
            except Exception:
                continue
            if isinstance(data, list):
                data = ",".join(str(d) for d in data)
            result[name] = data
        return result

    def key_last_write(self, key: Any) -> Optional[datetime]:
        try:
            ts = key.last_written_timestamp()
        except Exception:
            return None
        if isinstance(ts, datetime):
            if ts.tzinfo is None:
                return ts.replace(tzinfo=timezone.utc)
            return ts.astimezone(timezone.utc)
        return None

    def key_path(self, key: Any) -> str:
        try:
            path = key.path()
        except Exception:
            return ""
        return path or "Root"


def _utc(year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
