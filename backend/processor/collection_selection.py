"""Resolve built-in, custom, ad-hoc, and legacy path selections into acquisition profiles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from processor.models import CollectionProfile, Organization, System

from .acquisition_profiles import (
    AcquisitionProfile,
    ProfileArtifact,
    get_profile,
    profile_matches_system_os,
)
from .artifact_catalog import catalog_artifact_to_profile_artifacts, get_catalog_artifact
from .collection_profiles import resolve_profile_artifacts
from .falcon_acquire import validate_remote_path

SelectionType = Literal["builtin", "custom_profile", "ad_hoc"]

CUSTOM_PREFIX = "custom:"


class CollectionSelectionError(Exception):
    """Invalid collection selection; ``detail`` is safe for API responses."""

    def __init__(self, detail: str) -> None:
        self.detail = detail
        super().__init__(detail)


@dataclass(frozen=True)
class ResolvedCollectionSelection:
    profile: AcquisitionProfile
    storage_profile_id: str
    profile_name: str
    selection_type: SelectionType


def _normalize_system_os(system: System) -> str:
    from .acquisition_profiles import _normalize_os

    return _normalize_os(system.os or "")


def _dedupe_artifacts(artifacts: list[ProfileArtifact]) -> list[ProfileArtifact]:
    seen: set[str] = set()
    rows: list[ProfileArtifact] = []
    for artifact in artifacts:
        key = artifact.remote_path.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        rows.append(artifact)
    return rows


def _ad_hoc_display_name(*, artifact_ids: list[str], custom_paths: list[dict[str, str]]) -> str:
    parts: list[str] = []
    if artifact_ids:
        parts.append(f"{len(artifact_ids)} catalog artifact(s)")
    if custom_paths:
        parts.append(f"{len(custom_paths)} custom path(s)")
    if not parts:
        return "Ad-hoc selection"
    return "Ad-hoc: " + ", ".join(parts)


def _artifacts_from_ad_hoc(
    *,
    profile_os: str,
    artifact_ids: list[Any],
    custom_paths: list[Any],
) -> list[ProfileArtifact]:
    if not isinstance(artifact_ids, list):
        raise CollectionSelectionError("artifact_ids must be a list of catalog artifact ids.")
    if custom_paths is not None and not isinstance(custom_paths, list):
        raise CollectionSelectionError(
            "custom_paths must be a list of {label, remote_path} objects."
        )
    custom_paths = custom_paths or []

    rows: list[ProfileArtifact] = []
    seen_ids: set[str] = set()
    for entry in artifact_ids:
        if not isinstance(entry, str):
            raise CollectionSelectionError("artifact_ids must contain string catalog ids.")
        art_id = entry.strip()
        if not art_id:
            raise CollectionSelectionError("artifact_ids must not contain empty strings.")
        artifact = get_catalog_artifact(art_id)
        if artifact is None:
            raise CollectionSelectionError(f"Unknown catalog artifact id: {art_id}.")
        if artifact.os != profile_os:
            raise CollectionSelectionError(
                f"Artifact {art_id} is for {artifact.os}, not {profile_os}."
            )
        if art_id not in seen_ids:
            rows.extend(catalog_artifact_to_profile_artifacts(art_id))
            seen_ids.add(art_id)

    for index, entry in enumerate(custom_paths):
        if not isinstance(entry, dict):
            raise CollectionSelectionError(f"custom_paths[{index}] must be an object.")
        label = str(entry.get("label") or "").strip()
        remote_path = str(entry.get("remote_path") or "").strip()
        if not label or not remote_path:
            raise CollectionSelectionError(f"custom_paths[{index}] requires label and remote_path.")
        path_err = validate_remote_path(remote_path)
        if path_err:
            raise CollectionSelectionError(f"custom_paths[{index}]: {path_err}")
        rows.append(ProfileArtifact(label=label, remote_path=remote_path, notes=""))

    return _dedupe_artifacts(rows)


def _artifacts_from_remote_paths(remote_paths: list[Any]) -> list[ProfileArtifact]:
    if not isinstance(remote_paths, list):
        raise CollectionSelectionError(
            "remote_paths must be a list of {label, remote_path} objects."
        )
    rows: list[ProfileArtifact] = []
    for index, entry in enumerate(remote_paths):
        if not isinstance(entry, dict):
            continue
        label = (entry.get("label") or entry.get("remote_path") or "").strip()
        path = (entry.get("remote_path") or "").strip()
        if not path:
            continue
        path_err = validate_remote_path(path)
        if path_err:
            raise CollectionSelectionError(f"remote_paths[{index}]: {path_err}")
        rows.append(ProfileArtifact(label=label or path, remote_path=path, notes=""))
    return _dedupe_artifacts(rows)


def _load_custom_profile(
    organization: Organization,
    profile_id: str,
    *,
    system_os: str,
) -> tuple[CollectionProfile, AcquisitionProfile]:
    if not profile_id.startswith(CUSTOM_PREFIX):
        raise CollectionSelectionError(f"Unknown acquisition profile: {profile_id}")
    raw_id = profile_id[len(CUSTOM_PREFIX) :].strip()
    if not raw_id.isdigit():
        raise CollectionSelectionError(f"Unknown acquisition profile: {profile_id}")
    try:
        db_id = int(raw_id)
    except ValueError:
        raise CollectionSelectionError(f"Unknown acquisition profile: {profile_id}") from None

    row = CollectionProfile.objects.filter(id=db_id, organization=organization).first()
    if row is None:
        raise CollectionSelectionError("Custom profile not found for this organization.")
    if row.archived:
        raise CollectionSelectionError("Custom profile is archived.")
    if _normalize_system_os_value(row.os) != system_os and system_os:
        raise CollectionSelectionError(
            f"Profile {profile_id} does not match this host's OS ({system_os or 'unknown'})."
        )

    artifacts = _dedupe_artifacts(resolve_profile_artifacts(row))
    if not artifacts:
        raise CollectionSelectionError("Custom profile has no artifacts to collect.")

    profile = AcquisitionProfile(
        id=row.public_id,
        name=row.name,
        description=row.description,
        os_targets=[row.os],
        artifacts=artifacts,
    )
    return row, profile


def _normalize_system_os_value(os_value: str) -> str:
    from .acquisition_profiles import _normalize_os

    return _normalize_os(os_value)


def resolve_collection_selection(
    system: System,
    *,
    profile_id: str | None = None,
    artifact_ids: list[Any] | None = None,
    custom_paths: list[Any] | None = None,
    remote_paths: list[Any] | None = None,
) -> ResolvedCollectionSelection:
    """
    Resolve request fields into a concrete ``AcquisitionProfile`` and storage metadata.

    Exactly one of profile_id, artifact_ids (with optional custom_paths), or remote_paths
    must be provided.
    """
    has_profile = bool((profile_id or "").strip())
    has_remote = remote_paths is not None
    has_ad_hoc = artifact_ids is not None or (
        custom_paths is not None and not has_profile and not has_remote
    )

    modes = sum(1 for flag in (has_profile, has_ad_hoc, has_remote) if flag)
    if modes == 0:
        raise CollectionSelectionError("profile_id, artifact_ids, or remote_paths is required.")
    if modes > 1:
        raise CollectionSelectionError(
            "Provide only one of profile_id, artifact_ids, or remote_paths."
        )

    system_os = _normalize_system_os(system)

    if has_profile:
        pid = (profile_id or "").strip()
        if pid.startswith(CUSTOM_PREFIX):
            _row, profile = _load_custom_profile(system.organization, pid, system_os=system_os)
            if not profile_matches_system_os(profile, system.os or ""):
                raise CollectionSelectionError(
                    f"Profile {pid} does not match this host's OS ({system.os or 'unknown'})."
                )
            return ResolvedCollectionSelection(
                profile=profile,
                storage_profile_id=pid,
                profile_name=profile.name,
                selection_type="custom_profile",
            )

        builtin = get_profile(pid)
        if not builtin:
            raise CollectionSelectionError(f"Unknown acquisition profile: {pid}")
        if not profile_matches_system_os(builtin, system.os or ""):
            raise CollectionSelectionError(
                f"Profile {pid} does not match this host's OS ({system.os or 'unknown'})."
            )
        return ResolvedCollectionSelection(
            profile=builtin,
            storage_profile_id=pid,
            profile_name=builtin.name,
            selection_type="builtin",
        )

    if has_ad_hoc:
        profile_os = system_os
        if profile_os not in ("windows", "macos"):
            raise CollectionSelectionError(
                f"Cannot build ad-hoc selection for host OS {system.os or 'unknown'}."
            )
        artifacts = _artifacts_from_ad_hoc(
            profile_os=profile_os,
            artifact_ids=artifact_ids or [],
            custom_paths=custom_paths or [],
        )
        if not artifacts:
            raise CollectionSelectionError(
                "At least one catalog artifact or custom path is required."
            )
        display = _ad_hoc_display_name(
            artifact_ids=list(artifact_ids or []),
            custom_paths=list(custom_paths or []),
        )
        profile = AcquisitionProfile(
            id="ad_hoc",
            name=display,
            description="",
            os_targets=[profile_os],
            artifacts=artifacts,
        )
        return ResolvedCollectionSelection(
            profile=profile,
            storage_profile_id="",
            profile_name=display,
            selection_type="ad_hoc",
        )

    artifacts = _artifacts_from_remote_paths(remote_paths or [])
    if not artifacts:
        raise CollectionSelectionError("No valid paths in remote_paths.")
    display = f"Manual paths ({len(artifacts)} file(s))"
    profile_os = system_os or "windows"
    profile = AcquisitionProfile(
        id="ad_hoc",
        name=display,
        description="",
        os_targets=[profile_os] if profile_os else [],
        artifacts=artifacts,
    )
    return ResolvedCollectionSelection(
        profile=profile,
        storage_profile_id="",
        profile_name=display,
        selection_type="ad_hoc",
    )


def all_steps_unsupported_error(plan) -> str | None:
    """When every plan step is unsupported, return a user-facing error string."""
    from .edr_collection.types import CollectionPlan

    if not isinstance(plan, CollectionPlan):
        return None
    if plan.supported_count > 0:
        return None
    reasons: list[str] = []
    for step in plan.steps:
        if step.status == "unsupported" and step.reason:
            reasons.append(step.reason)
    if reasons:
        unique = list(dict.fromkeys(reasons))
        joined = "; ".join(unique[:8])
        if len(unique) > 8:
            joined += f"; …and {len(unique) - 8} more"
        return f"No artifacts can be collected on this provider. {joined}"
    return "No artifacts can be collected on this provider."


def resolve_sentinelone_tier(organization: Organization) -> str | None:
    from processor.models import OrganizationSentinelOneIntegration

    s1_row = OrganizationSentinelOneIntegration.objects.filter(organization=organization).first()
    if s1_row and isinstance(s1_row.capabilities_snapshot, dict):
        raw_tier = s1_row.capabilities_snapshot.get("tier")
        if isinstance(raw_tier, str):
            return raw_tier
    return None


def selection_audit_details(resolved: ResolvedCollectionSelection) -> dict[str, str]:
    payload: dict[str, str] = {
        "profile_name": resolved.profile_name,
        "selection_type": resolved.selection_type,
    }
    if resolved.storage_profile_id:
        payload["profile_id"] = resolved.storage_profile_id
    return payload
