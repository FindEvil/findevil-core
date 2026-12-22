"""SentinelOne Control-tier collection planning (File Fetch translation)."""

from __future__ import annotations

import re
from typing import Iterable

from processor.models import System

from .types import CollectionLimits, CollectionPlan, PlanStep

FILE_FETCH_MAX_PATHS_PER_COMMAND = 10
FILE_FETCH_MAX_BYTES_PER_COMMAND = 10 * 1024 * 1024
FILE_FETCH_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024

_DEFAULT_TIER = "Control"

_USERS_DIR_WILDCARD_RE = re.compile(r"(?i)(^|[\\/])Users\\\*([\\/]|$)")


def sentinelone_license_notice(tier: str | None = None) -> str:
    """Analyst-facing notice for Control / base-tier File Fetch collections."""
    label = (tier or _DEFAULT_TIER).strip() or _DEFAULT_TIER
    return (
        f"This host's SentinelOne license ({label}) doesn't include remote forensic collections, "
        "so Find Evil Core collects only small files with SentinelOne File Fetch. Larger artifacts "
        "such as the MFT, event logs, and SYSTEM/SOFTWARE hives are skipped."
    )


def _tier_skip_reason(artifact_label: str) -> str:
    return (
        f"{artifact_label} is not collected on SentinelOne Control: File Fetch is limited to "
        "small, exact paths (about 10 MB per command). Use Remote Ops Forensics or client-side "
        "collection with cloud-bucket intake for full triage."
    )


def _no_windows_username_skip_reason() -> str:
    return (
        "SentinelOne agent inventory for this host does not include a logged-in Windows username "
        "(for example lastLoggedInUserName from the agents API), so this per-user path cannot be "
        "resolved for File Fetch."
    )


def _remaining_wildcard_skip_reason() -> str:
    return (
        "SentinelOne File Fetch requires an exact path. This profile path still contains wildcards "
        "that cannot be resolved from SentinelOne inventory."
    )


def _path_lower(path: str) -> str:
    return path.replace("/", "\\").lower()


def _uses_users_dir_wildcard(path: str) -> bool:
    return bool(_USERS_DIR_WILDCARD_RE.search(path.replace("/", "\\")))


def is_tier_limited_artifact(label: str, remote_path: str) -> bool:
    """
    True when the artifact is outside Control File Fetch limits by design.

    SAM and Amcache are intentionally collectible (may fail at runtime on size).
    """
    norm = _path_lower(remote_path)
    exact_label = (label or "").strip().lower()

    if "$mft" in norm or exact_label == "mft":
        return True
    if "\\winevt\\logs\\security.evtx" in norm or exact_label == "security.evtx":
        return True
    if "\\winevt\\logs\\system.evtx" in norm or exact_label == "system.evtx":
        return True
    if norm.endswith("\\config\\system") or exact_label == "system":
        return True
    if norm.endswith("\\config\\software") or exact_label == "software":
        return True
    if "\\winevt\\logs\\" in norm and norm.endswith(".evtx"):
        return True
    return False


def _windows_usernames(system: System) -> list[str]:
    meta = system.system_metadata or {}
    raw = meta.get("edr_windows_usernames")
    if isinstance(raw, list):
        names = [str(item).strip() for item in raw if str(item).strip()]
        if names:
            return names
    primary = str(meta.get("edr_primary_username") or "").strip()
    if primary:
        return [primary]
    return []


def _chrome_profile_names(system: System) -> list[str]:
    meta = system.system_metadata or {}
    raw = meta.get("edr_chrome_profile_names")
    if isinstance(raw, list):
        names = [str(item).strip() for item in raw if str(item).strip()]
        if names:
            return names
    return ["Default"]


def _expand_users_dir_segment(path: str, user: str) -> str:
    """Replace only the ``Users\\*`` segment with a concrete account name."""
    normalized = path.replace("/", "\\")

    def repl(match: re.Match[str]) -> str:
        prefix = match.group(1) or ""
        suffix = match.group(2) or ""
        return f"{prefix}Users\\{user}{suffix}"

    return _USERS_DIR_WILDCARD_RE.sub(repl, normalized, count=1)


def resolve_exact_paths(system: System, remote_path: str) -> list[str]:
    """
    Expand profile wildcards into exact paths using SentinelOne-synced host facts.

    Returns an empty list when paths cannot be resolved.
    """
    path = (remote_path or "").strip()
    if not path:
        return []
    if "*" not in path and "?" not in path:
        return [path]

    users_segment = _uses_users_dir_wildcard(path)
    users = _windows_usernames(system) if users_segment else []

    if users_segment and not users:
        return []

    if not users_segment:
        return []

    results: list[str] = []
    for user in users:
        expanded = _expand_users_dir_segment(path, user)
        if re.search(r"(?i)User Data\\\*", expanded):
            for profile in _chrome_profile_names(system):
                candidate = re.sub(
                    r"(?i)User Data\\\*",
                    f"User Data\\{profile}",
                    expanded,
                    count=1,
                )
                if "*" not in candidate and "?" not in candidate:
                    results.append(candidate)
            continue
        if "*" in expanded or "?" in expanded:
            continue
        results.append(expanded)

    seen: set[str] = set()
    unique: list[str] = []
    for item in results:
        key = item.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


def _wildcard_skip_reason(system: System, remote_path: str) -> str:
    if _uses_users_dir_wildcard(remote_path) and not _windows_usernames(system):
        return _no_windows_username_skip_reason()
    return _remaining_wildcard_skip_reason()


def plan_sentinelone_step(system: System, artifact_label: str, remote_path: str) -> list[PlanStep]:
    """Return one or more plan steps for a profile artifact row."""
    label = (artifact_label or "").strip() or remote_path
    path = (remote_path or "").strip()

    if is_tier_limited_artifact(label, path):
        return [
            PlanStep(
                label=label,
                remote_path=path,
                native=path,
                status="unsupported",
                reason=_tier_skip_reason(label),
            )
        ]

    if "*" in path or "?" in path:
        if not _uses_users_dir_wildcard(path):
            return [
                PlanStep(
                    label=label,
                    remote_path=path,
                    native=path,
                    status="unsupported",
                    reason=_remaining_wildcard_skip_reason(),
                )
            ]
        resolved = resolve_exact_paths(system, path)
        if not resolved:
            return [
                PlanStep(
                    label=label,
                    remote_path=path,
                    native=path,
                    status="unsupported",
                    reason=_wildcard_skip_reason(system, path),
                )
            ]
        return [
            PlanStep(
                label=label,
                remote_path=resolved_path,
                native=resolved_path,
                status="ok",
            )
            for resolved_path in resolved
        ]

    return [
        PlanStep(
            label=label,
            remote_path=path,
            native=path,
            status="ok",
        )
    ]


def build_sentinelone_plan(profile, system: System, *, tier: str | None = None) -> CollectionPlan:
    steps: list[PlanStep] = []
    for artifact in profile.artifacts:
        steps.extend(plan_sentinelone_step(system, artifact.label, artifact.remote_path))
    notice = sentinelone_license_notice(tier)
    limits = CollectionLimits(
        max_bytes=FILE_FETCH_MAX_BYTES_PER_COMMAND,
        max_file_size=FILE_FETCH_MAX_DOWNLOAD_BYTES,
        timeout_seconds=3600,
    )
    return CollectionPlan(steps=steps, limits=limits, notice=notice)


def batch_fetch_paths(
    paths: Iterable[str], *, chunk_size: int = FILE_FETCH_MAX_PATHS_PER_COMMAND
) -> list[list[str]]:
    """Batch exact paths into File Fetch commands (max 10 paths each)."""
    items = [p for p in paths if (p or "").strip()]
    batches: list[list[str]] = []
    for index in range(0, len(items), max(1, int(chunk_size))):
        batches.append(items[index : index + chunk_size])
    return batches
