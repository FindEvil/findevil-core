"""Single hive reader seam for ShellBags (and future shared hive consumers).

Backed by :func:`registry_recovery.open_hive_with_recovery` (YARP today).
When the registry spike (#358) picks another reader, swap this module only —
callers keep the same ``open`` / ``value`` / ``values`` / ``timestamp`` surface.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from yarp import RegistryFile

from .registry_recovery import (
    REGISTRY_TRAVERSAL_ERRORS,
    open_hive_with_recovery,
)

# Open failures that mean "not a usable hive" rather than programmer error.
HIVE_OPEN_ERRORS = (
    OSError,
    RegistryFile.FileSizeException,
    RegistryFile.BaseBlockException,
    RegistryFile.NotSupportedException,
    *REGISTRY_TRAVERSAL_ERRORS,
)

# YARP name/data decode failures (see yarp.RegistryValue.name / data_raw).
_VALUE_DECODE_ERRORS = (*REGISTRY_TRAVERSAL_ERRORS, UnicodeDecodeError)


class HiveKeyNotFoundError(Exception):
    """Raised when a key path is missing (legacy ShellBags RegistryKeyNotFoundException)."""


class HiveValueNotFoundError(Exception):
    """Raised when a named value is missing (legacy ShellBags RegistryValueNotFoundException)."""


class HiveCellError(Exception):
    """Truncated/corrupt hive cell or truncated hive without key lookup."""


class HiveOpenError(Exception):
    """Hive could not be opened even in truncated mode."""


class HiveValue:
    """Value wrapper with a legacy ShellBags-compatible ``name`` / ``value`` surface."""

    def __init__(self, yarp_value: Any) -> None:
        self._value = yarp_value

    def name(self) -> str:
        try:
            return self._value.name() or ""
        except _VALUE_DECODE_ERRORS:
            return ""

    def value(self) -> Any:
        """Return value data.

        Prefer ``data_raw()`` so REG_BINARY matches the legacy ShellBags bytes
        (MRUListEx dword stream and shell-item blobs) for golden parity.
        """
        try:
            raw = self._value.data_raw()
            if isinstance(raw, (bytes, bytearray)):
                return bytes(raw)
        except _VALUE_DECODE_ERRORS:
            pass
        try:
            return self._value.data()
        except REGISTRY_TRAVERSAL_ERRORS:
            raise
        except Exception as exc:
            raise HiveCellError(str(exc)) from exc


class HiveKey:
    """Key wrapper with a legacy ShellBags-compatible walk surface."""

    def __init__(self, yarp_key: Any) -> None:
        self._key = yarp_key

    def value(self, name: str) -> HiveValue:
        # YARP returns None when the named value is absent; do not map other
        # failures to HiveValueNotFoundError.
        try:
            yarp_value = self._key.value(name)
        except REGISTRY_TRAVERSAL_ERRORS:
            raise
        if yarp_value is None:
            raise HiveValueNotFoundError(name)
        return HiveValue(yarp_value)

    def values(self) -> list[HiveValue]:
        try:
            return [HiveValue(v) for v in self._key.values()]
        except REGISTRY_TRAVERSAL_ERRORS:
            raise
        except Exception as exc:
            raise HiveCellError(str(exc)) from exc

    def remnant_values(self) -> list[HiveValue]:
        """Deleted/slack values still associated with this key (YARP)."""
        remnant = getattr(self._key, "remnant_values", None)
        if remnant is None:
            return []
        try:
            return [HiveValue(v) for v in remnant()]
        except REGISTRY_TRAVERSAL_ERRORS:
            return []
        except Exception as exc:
            raise HiveCellError(str(exc)) from exc

    def timestamp(self) -> Any:
        try:
            return self._key.last_written_timestamp()
        except REGISTRY_TRAVERSAL_ERRORS:
            raise
        except Exception as exc:
            raise HiveCellError(str(exc)) from exc


class HiveHandle:
    """Opened hive: ``open(path)`` like the legacy ShellBags ``Registry.open``."""

    def __init__(
        self,
        hive: Any,
        *,
        is_truncated: bool,
        recovered_from_logs: bool = False,
    ) -> None:
        self._hive = hive
        self.is_truncated = is_truncated
        self.recovered_from_logs = bool(recovered_from_logs)

    def open(self, path: str) -> HiveKey:
        cleaned = path.replace("/", "\\").lstrip("\\")
        find_key = getattr(self._hive, "find_key", None)
        if find_key is None:
            raise HiveCellError("truncated hive does not support key path lookup")
        try:
            key = find_key(cleaned)
        except REGISTRY_TRAVERSAL_ERRORS:
            raise
        except Exception as exc:
            raise HiveCellError(str(exc)) from exc
        if key is None:
            raise HiveKeyNotFoundError(path)
        return HiveKey(key)

    def prepare_deleted_scan(self) -> Any:
        """Return the underlying YARP hive after an optional consistency walk.

        Callers (ShellBags deleted BagMRU recovery) must use this seam instead of
        reaching into ``_hive``. Walk failures are ignored; the hive is still
        returned for best-effort scanning.
        """
        hive = self._hive
        walk = getattr(hive, "walk_everywhere", None)
        if callable(walk):
            try:
                walk()
            except REGISTRY_TRAVERSAL_ERRORS:
                pass
        return hive


@contextmanager
def open_hive(hive_path: Path | str) -> Iterator[HiveHandle]:
    """Open a hive through ``open_hive_with_recovery`` (YARP + log replay).

    Yields a :class:`HiveHandle`. Raises :class:`HiveOpenError` when the file
    cannot be opened as a hive.
    """
    path = Path(hive_path)
    try:
        with open_hive_with_recovery(path) as (hive, is_truncated, recovered):
            yield HiveHandle(
                hive,
                is_truncated=is_truncated,
                recovered_from_logs=bool(recovered),
            )
    except HIVE_OPEN_ERRORS as exc:
        raise HiveOpenError(str(exc)) from exc
