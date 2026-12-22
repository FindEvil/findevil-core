"""Load and validate static acquisition profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .falcon_acquire import validate_remote_path

_PROFILES_PATH = Path(__file__).resolve().parent / "acquisition_profiles.yaml"


@dataclass(frozen=True)
class ProfileArtifact:
    label: str
    remote_path: str
    notes: str = ""


@dataclass(frozen=True)
class AcquisitionProfile:
    id: str
    name: str
    description: str
    os_targets: list[str]
    artifacts: list[ProfileArtifact] = field(default_factory=list)


def _normalize_os(os_value: str) -> str:
    value = (os_value or "").strip().lower()
    if value in ("windows", "win"):
        return "windows"
    if value in ("macos", "mac", "darwin", "osx"):
        return "macos"
    if value in ("linux",):
        return "linux"
    return value


def _load_raw_profiles() -> dict[str, Any]:
    with _PROFILES_PATH.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    profiles = data.get("profiles") or {}
    if not isinstance(profiles, dict):
        raise ValueError("acquisition_profiles.yaml: profiles must be a mapping")
    return profiles


def _parse_profile(profile_id: str, raw: dict[str, Any]) -> AcquisitionProfile:
    catalog_refs = raw.get("catalog_artifacts")
    if catalog_refs:
        from .artifact_catalog import resolve_profile_catalog_refs

        if not isinstance(catalog_refs, list):
            raise ValueError(f"Profile {profile_id}: catalog_artifacts must be a list")
        artifacts = resolve_profile_catalog_refs(catalog_refs)
    else:
        artifacts = []
        for entry in raw.get("artifacts") or []:
            if not isinstance(entry, dict):
                continue
            label = str(entry.get("label") or "").strip()
            remote_path = str(entry.get("remote_path") or "").strip()
            if not label or not remote_path:
                continue
            path_err = validate_remote_path(remote_path)
            if path_err:
                raise ValueError(f"Profile {profile_id}: invalid path for {label}: {path_err}")
            artifacts.append(
                ProfileArtifact(
                    label=label,
                    remote_path=remote_path,
                    notes=str(entry.get("notes") or "").strip(),
                )
            )
    if not artifacts:
        raise ValueError(f"Profile {profile_id} has no valid artifacts")

    os_targets = [
        _normalize_os(str(item)) for item in (raw.get("os_targets") or []) if str(item).strip()
    ]
    return AcquisitionProfile(
        id=profile_id,
        name=str(raw.get("name") or profile_id).strip(),
        description=str(raw.get("description") or "").strip(),
        os_targets=os_targets,
        artifacts=artifacts,
    )


@lru_cache(maxsize=1)
def _all_profiles() -> dict[str, AcquisitionProfile]:
    profiles: dict[str, AcquisitionProfile] = {}
    for profile_id, raw in _load_raw_profiles().items():
        if not isinstance(raw, dict):
            continue
        profiles[profile_id] = _parse_profile(profile_id, raw)
    return profiles


def get_profile(profile_id: str) -> AcquisitionProfile | None:
    """Return a profile by id, or None if unknown."""
    return _all_profiles().get(profile_id)


def list_profiles(os_filter: str | None = None) -> list[AcquisitionProfile]:
    """Return profiles, optionally filtered by host OS."""
    profiles = list(_all_profiles().values())
    if not os_filter:
        return profiles
    normalized = _normalize_os(os_filter)
    return [profile for profile in profiles if normalized in profile.os_targets]


def profile_matches_system_os(profile: AcquisitionProfile, system_os: str) -> bool:
    """True when the host OS is in the profile's os_targets."""
    if not profile.os_targets:
        return True
    normalized = _normalize_os(system_os)
    if not normalized:
        return False
    return normalized in profile.os_targets


def profile_to_dict(profile: AcquisitionProfile) -> dict[str, Any]:
    """Serialize a profile for API responses."""
    return {
        "id": profile.id,
        "name": profile.name,
        "description": profile.description,
        "os_targets": profile.os_targets,
        "artifact_count": len(profile.artifacts),
        "artifacts": [
            {
                "label": artifact.label,
                "remote_path": artifact.remote_path,
                "notes": artifact.notes,
            }
            for artifact in profile.artifacts
        ],
    }


def clear_profile_cache() -> None:
    """Clear cached profiles (for tests)."""
    _all_profiles.cache_clear()
    from .artifact_catalog import clear_catalog_cache

    clear_catalog_cache()
