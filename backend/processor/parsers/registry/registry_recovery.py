"""Shared YARP registry hive open/recovery helpers."""

from __future__ import annotations

import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, NamedTuple, Optional

from yarp import Registry, RegistryFile
from yarp.RegistryRecords import ParseException

REGISTRY_TRAVERSAL_ERRORS = (
    Registry.RegistryException,
    Registry.WalkException,
    RegistryFile.CellOffsetException,
    RegistryFile.ReadException,
    RegistryFile.HiveCellException,
    RegistryFile.HiveBinException,
    ParseException,
    UnicodeDecodeError,
)

_LOG_SUFFIXES = ("log", "log1", "log2")


class DiscoveredTransactionLogs(NamedTuple):
    """Sibling transaction log paths for a registry hive."""

    log_path: Optional[str]
    log1_path: Optional[str]
    log2_path: Optional[str]


@dataclass
class OpenHiveResult:
    hive: Any
    is_truncated: bool
    recovered_from_logs: bool
    handles: list


def is_registry_hive_file(file_path: Path) -> bool:
    """Return True when the file begins with the registry hive magic (regf)."""
    try:
        with open(file_path, "rb") as hive_file:
            return hive_file.read(4) == b"regf"
    except OSError:
        return False


def discover_transaction_logs(hive_path: Path | str) -> DiscoveredTransactionLogs:
    """Find .LOG/.LOG1/.LOG2 siblings next to a hive, case-insensitively.

    Collector dumps often mix casing (``ntuser.dat`` with ``NTUSER.DAT.LOG1``).
    On case-sensitive filesystems YARP's DiscoverLogFiles only tries lower/upper
    variants of the hive basename, so mixed-case siblings are missed. Scan the
    directory once and match by casefold.
    """
    primary = Path(hive_path)
    directory = primary.parent
    hive_key = primary.name.casefold()
    found: dict[str, Optional[str]] = {suffix: None for suffix in _LOG_SUFFIXES}

    try:
        entries = list(directory.iterdir())
    except OSError:
        return DiscoveredTransactionLogs(None, None, None)

    for entry in entries:
        try:
            if not entry.is_file():
                continue
        except OSError:
            continue
        name_cf = entry.name.casefold()
        for suffix in _LOG_SUFFIXES:
            if name_cf == f"{hive_key}.{suffix}" and found[suffix] is None:
                found[suffix] = str(entry)

    return DiscoveredTransactionLogs(
        log_path=found["log"],
        log1_path=found["log1"],
        log2_path=found["log2"],
    )


def _open_log_file(log_path: Optional[str]) -> tuple[Optional[Any], list]:
    if not log_path or not os.path.isfile(log_path):
        return None, []
    log_fh = open(log_path, "rb")
    return log_fh, [log_fh]


def open_hive_with_recovery_state(input_file: Path) -> OpenHiveResult:
    """Open hive with log recovery; caller must close returned handles."""
    primary_fh = open(input_file, "rb")
    handles: list = [primary_fh]

    log_files = discover_transaction_logs(input_file)
    log_fh, log_handles = _open_log_file(log_files.log_path)
    handles.extend(log_handles)
    log1_fh, log1_handles = _open_log_file(log_files.log1_path)
    handles.extend(log1_handles)
    log2_fh, log2_handles = _open_log_file(log_files.log2_path)
    handles.extend(log2_handles)

    truncated = False
    recovered = False
    try:
        hive = Registry.RegistryHive(primary_fh)
    except (RegistryFile.NotSupportedException, RegistryFile.BaseBlockException):
        log = RegistryFile.NewLogFile(primary_fh)
        primary_fh.close()
        handles.remove(primary_fh)
        primary_fh = log.rebuild_primary_file_using_remnant_log_entries(True)
        handles.append(primary_fh)
        truncated = True
        hive = Registry.RegistryHiveTruncated(primary_fh)
        return OpenHiveResult(hive, truncated, recovered, handles)
    except Registry.RegistryException:
        truncated = True
        hive = Registry.RegistryHiveTruncated(primary_fh)
        return OpenHiveResult(hive, truncated, recovered, handles)

    try:
        recovery_result = hive.recover_auto(log_fh, log1_fh, log2_fh)
        recovered = bool(recovery_result.recovered)
    except Registry.AutoRecoveryException:
        pass

    return OpenHiveResult(hive, truncated, recovered, handles)


def close_hive_handles(handles: list) -> None:
    for handle in handles:
        try:
            handle.close()
        except OSError:
            pass


@contextmanager
def open_hive_with_recovery(input_file: Path) -> Iterator[tuple[Any, bool, bool]]:
    """
    Open a hive with sibling transaction logs and recover_auto when possible.

    Yields (hive, is_truncated, recovered_from_logs). Closes file handles on exit.
    """
    state = open_hive_with_recovery_state(input_file)
    try:
        yield state.hive, state.is_truncated, state.recovered_from_logs
    finally:
        close_hive_handles(state.handles)


def record_signature(record: dict) -> tuple:
    """Dedup signature for supplemental RegBack merge."""
    return (
        record.get("type", ""),
        record.get("key_path", ""),
        record.get("value_name", ""),
        bool(record.get("is_deleted", False)),
    )
