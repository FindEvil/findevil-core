"""Classify registry hive paths and group scanner discoveries for orchestration."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

REGISTRY_SCANNER_NAME = "registry"
REGISTRY_PARSER_NAME = "registry"
_HIVE_BASENAME_RE = re.compile(
    r"^(?i:sam|software|system|security|default|ntuser\.dat|usrclass\.dat|amcache\.hve)(?:\.old)?$"
)
_SUPPORTING_TX_LOG_RE = re.compile(r"\.log[12]$", re.IGNORECASE)
_REGISTRY_HIVE_LOG_RE = re.compile(
    r"^(?:sam|software|system|security|default|ntuser\.dat|usrclass\.dat|amcache\.hve|components|drivers|bcd|bbi|elam)(?:\.old)?\.log$",
    re.IGNORECASE,
)


class HiveSource(str, Enum):
    PRIMARY = "primary"
    REGBACK = "regback"
    OLD = "old"


def is_supporting_registry_log_path(path: str) -> bool:
    """True for transaction log siblings (not standalone parse targets)."""
    normalized = path.replace("\\", "/")
    basename = os.path.basename(normalized)
    return bool(_SUPPORTING_TX_LOG_RE.search(basename) or _REGISTRY_HIVE_LOG_RE.match(basename))


def hive_basename(filename: str) -> str:
    """Normalize hive filename to grouping key (strip .OLD)."""
    name = filename.upper()
    if name.endswith(".OLD"):
        return name[:-4]
    return name


def _dedupe_primary_key(hive_key: str, rel_path: str) -> str:
    normalized = rel_path.replace("\\", "/").strip("/")
    return f"{hive_key}:{normalized}"


def classify_registry_path(rel_path: str) -> HiveSource:
    normalized = rel_path.replace("\\", "/").lower()
    basename = os.path.basename(normalized)
    if basename.endswith(".old"):
        return HiveSource.OLD
    if "/regback/" in normalized:
        return HiveSource.REGBACK
    return HiveSource.PRIMARY


@dataclass
class RegistryHiveGroup:
    hive_name: str
    primary: dict[str, Any] | None = None
    backups: list[dict[str, Any]] = field(default_factory=list)


def _is_registry_discovery(item: dict[str, Any]) -> bool:
    parser = (item.get("parser_info") or {}).get("parser", "")
    scanner = item.get("scanner", "")
    return parser == REGISTRY_PARSER_NAME or scanner == REGISTRY_SCANNER_NAME


def group_registry_discoveries(discovered: list[dict]) -> dict[str, RegistryHiveGroup]:
    """Partition registry scanner matches by hive basename and source priority."""
    groups: dict[str, RegistryHiveGroup] = {}
    for item in discovered:
        if not _is_registry_discovery(item):
            continue
        rel_path = item.get("remote_path") or item.get("full_path", "")
        basename = os.path.basename(rel_path.replace("\\", "/"))
        if not _HIVE_BASENAME_RE.match(basename):
            continue
        key = hive_basename(basename)
        source = classify_registry_path(rel_path)
        if source == HiveSource.PRIMARY:
            if key in groups and groups[key].primary is not None:
                key = _dedupe_primary_key(key, rel_path)
            group = groups.setdefault(key, RegistryHiveGroup(hive_name=hive_basename(basename)))
            group.primary = item
        else:
            group = groups.setdefault(key, RegistryHiveGroup(hive_name=key))
            group.backups.append(item)

    for group in groups.values():
        group.backups.sort(
            key=lambda item: (
                0
                if classify_registry_path(item.get("remote_path", "")) == HiveSource.REGBACK
                else 1,
                item.get("remote_path", ""),
            )
        )
    return groups


def partition_discoveries(
    discovered: list[dict],
) -> tuple[list[dict], dict[str, RegistryHiveGroup]]:
    """Split non-registry items from grouped registry hive discoveries.

    A single file can match more than one scanner (NTUSER.DAT is both registry
    and shellbags). Only registry discoveries are grouped; other parsers on the
    same path stay in ``non_registry`` so they still dispatch.
    """
    registry_groups = group_registry_discoveries(discovered)
    non_registry = [item for item in discovered if not _is_registry_discovery(item)]
    return non_registry, registry_groups
