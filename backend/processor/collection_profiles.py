"""Validation and serialization for organization custom collection profiles."""

from __future__ import annotations

from typing import Any

from django.contrib.auth.models import User
from django.db import IntegrityError

from processor.falcon_acquire import validate_remote_path
from processor.models import CollectionProfile, Organization

from .acquisition_profiles import ProfileArtifact, get_profile
from .artifact_catalog import (
    catalog_artifact_to_profile_artifacts,
    get_catalog_artifact,
    parse_profile_catalog_ref,
)

NAME_MAX_LENGTH = 128
DESCRIPTION_MAX_LENGTH = 4096

CREATE_FIELDS = frozenset({"name", "description", "os", "artifact_ids", "custom_paths"})
PATCH_FIELDS = frozenset({"name", "description", "artifact_ids", "custom_paths"})
CLONE_FIELDS = frozenset({"source", "profile_id", "id", "name"})

VALID_OS = frozenset({CollectionProfile.OS_WINDOWS, CollectionProfile.OS_MACOS})

AUDIT_EVENT_CREATE = "collection_profile_create"
AUDIT_EVENT_UPDATE = "collection_profile_update"
AUDIT_EVENT_CLONE = "collection_profile_clone"
AUDIT_EVENT_ARCHIVE = "collection_profile_archive"


class CollectionProfileValidationError(Exception):
    """Raised when profile payload fails validation; ``code`` maps to API errors."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(detail)


def _normalize_os(os_value: str) -> str:
    value = (os_value or "").strip().lower()
    if value in ("windows", "win"):
        return CollectionProfile.OS_WINDOWS
    if value in ("macos", "mac", "darwin", "osx"):
        return CollectionProfile.OS_MACOS
    return value


def _reject_unknown_fields(data: dict[str, Any], allowed: frozenset[str]) -> None:
    unknown = set(data.keys()) - allowed
    if unknown:
        raise CollectionProfileValidationError(
            "unknown_fields",
            f"Unknown fields: {', '.join(sorted(unknown))}.",
        )


def _validate_name(name: Any) -> str:
    if not isinstance(name, str):
        raise CollectionProfileValidationError("invalid_name", "name must be a string.")
    cleaned = name.strip()
    if not cleaned:
        raise CollectionProfileValidationError("invalid_name", "name is required.")
    if len(cleaned) > NAME_MAX_LENGTH:
        raise CollectionProfileValidationError(
            "invalid_name",
            f"name must be at most {NAME_MAX_LENGTH} characters.",
        )
    return cleaned


def _validate_description(description: Any) -> str:
    if description is None:
        return ""
    if not isinstance(description, str):
        raise CollectionProfileValidationError(
            "invalid_description", "description must be a string."
        )
    if len(description) > DESCRIPTION_MAX_LENGTH:
        raise CollectionProfileValidationError(
            "invalid_description",
            f"description must be at most {DESCRIPTION_MAX_LENGTH} characters.",
        )
    return description.strip()


def _validate_artifact_ids(raw: Any, *, profile_os: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise CollectionProfileValidationError(
            "invalid_artifact_ids",
            "artifact_ids must be a list of catalog artifact ids.",
        )
    ids: list[str] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, str):
            raise CollectionProfileValidationError(
                "invalid_artifact_ids",
                "artifact_ids must contain string catalog ids.",
            )
        art_id = entry.strip()
        if not art_id:
            raise CollectionProfileValidationError(
                "invalid_artifact_ids",
                "artifact_ids must not contain empty strings.",
            )
        artifact = get_catalog_artifact(art_id)
        if artifact is None:
            raise CollectionProfileValidationError(
                "unknown_artifact",
                f"Unknown catalog artifact id: {art_id}.",
            )
        if artifact.os != profile_os:
            raise CollectionProfileValidationError(
                "artifact_os_mismatch",
                f"Artifact {art_id} is for {artifact.os}, not {profile_os}.",
            )
        if art_id not in seen:
            ids.append(art_id)
            seen.add(art_id)
    return ids


def _validate_custom_paths(raw: Any) -> list[dict[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise CollectionProfileValidationError(
            "invalid_custom_paths",
            "custom_paths must be a list of {label, remote_path} objects.",
        )
    paths: list[dict[str, str]] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise CollectionProfileValidationError(
                "invalid_custom_paths",
                f"custom_paths[{index}] must be an object.",
            )
        unknown = set(entry.keys()) - {"label", "remote_path"}
        if unknown:
            raise CollectionProfileValidationError(
                "unknown_fields",
                f"custom_paths[{index}] has unknown fields.",
            )
        label = str(entry.get("label") or "").strip()
        remote_path = str(entry.get("remote_path") or "").strip()
        if not label or not remote_path:
            raise CollectionProfileValidationError(
                "invalid_custom_paths",
                f"custom_paths[{index}] requires label and remote_path.",
            )
        path_err = validate_remote_path(remote_path)
        if path_err:
            raise CollectionProfileValidationError(
                "invalid_custom_path",
                f"custom_paths[{index}]: {path_err}",
            )
        paths.append({"label": label, "remote_path": remote_path})
    return paths


def validate_profile_payload(
    data: dict[str, Any],
    *,
    for_create: bool,
    existing: CollectionProfile | None = None,
) -> dict[str, Any]:
    """Validate create or patch body; returns normalized field values."""
    if not isinstance(data, dict):
        raise CollectionProfileValidationError(
            "invalid_body", "Request body must be a JSON object."
        )
    allowed = CREATE_FIELDS if for_create else PATCH_FIELDS
    _reject_unknown_fields(data, allowed)

    profile_os = existing.os if existing else ""
    if for_create:
        if "os" not in data:
            raise CollectionProfileValidationError("invalid_os", "os is required.")
        profile_os = _normalize_os(str(data.get("os") or ""))
        if profile_os not in VALID_OS:
            raise CollectionProfileValidationError(
                "invalid_os",
                "os must be windows or macos.",
            )

    name = _validate_name(data["name"]) if "name" in data else (existing.name if existing else "")
    if for_create and not name:
        raise CollectionProfileValidationError("invalid_name", "name is required.")

    description = (
        _validate_description(data.get("description"))
        if "description" in data
        else (existing.description if existing else "")
    )

    artifact_ids = (
        _validate_artifact_ids(data.get("artifact_ids"), profile_os=profile_os)
        if "artifact_ids" in data
        else list(existing.artifact_ids or [])
        if existing
        else []
    )
    custom_paths = (
        _validate_custom_paths(data.get("custom_paths"))
        if "custom_paths" in data
        else list(existing.custom_paths or [])
        if existing
        else []
    )

    if not artifact_ids and not custom_paths:
        raise CollectionProfileValidationError(
            "empty_selection",
            "At least one catalog artifact or custom path is required.",
        )

    result: dict[str, Any] = {
        "artifact_ids": artifact_ids,
        "custom_paths": custom_paths,
    }
    if "name" in data or for_create:
        result["name"] = name
    if "description" in data or for_create:
        result["description"] = description
    if for_create:
        result["os"] = profile_os
    return result


def active_name_conflict(
    organization: Organization,
    *,
    name: str,
    os_name: str,
    exclude_id: int | None = None,
) -> bool:
    qs = CollectionProfile.objects.filter(
        organization=organization,
        os=os_name,
        archived=False,
        name__iexact=name.strip(),
    )
    if exclude_id is not None:
        qs = qs.exclude(id=exclude_id)
    return qs.exists()


def resolve_profile_artifacts(profile: CollectionProfile) -> list[ProfileArtifact]:
    rows: list[ProfileArtifact] = []
    for art_id in profile.artifact_ids or []:
        rows.extend(catalog_artifact_to_profile_artifacts(art_id))
    for entry in profile.custom_paths or []:
        if not isinstance(entry, dict):
            continue
        label = str(entry.get("label") or "").strip()
        remote_path = str(entry.get("remote_path") or "").strip()
        if label and remote_path:
            rows.append(ProfileArtifact(label=label, remote_path=remote_path, notes=""))
    return rows


def collection_profile_to_dict(
    profile: CollectionProfile,
    *,
    include_artifacts: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": profile.id,
        "public_id": profile.public_id,
        "name": profile.name,
        "description": profile.description,
        "os": profile.os,
        "artifact_ids": list(profile.artifact_ids or []),
        "custom_paths": list(profile.custom_paths or []),
        "archived": profile.archived,
        "created_at": profile.created_at.isoformat().replace("+00:00", "Z"),
        "updated_at": profile.updated_at.isoformat().replace("+00:00", "Z"),
        "created_by": profile.created_by.username if profile.created_by_id else None,
        "updated_by": profile.updated_by.username if profile.updated_by_id else None,
    }
    if include_artifacts:
        artifacts = resolve_profile_artifacts(profile)
        payload["artifact_count"] = len(artifacts)
        payload["artifacts"] = [
            {
                "label": artifact.label,
                "remote_path": artifact.remote_path,
                "notes": artifact.notes,
            }
            for artifact in artifacts
        ]
    return payload


def custom_profile_to_acquisition_dict(profile: CollectionProfile) -> dict[str, Any]:
    """Shape compatible with built-in ``profile_to_dict`` for acquisition-profiles API."""
    artifacts = resolve_profile_artifacts(profile)
    return {
        "id": profile.public_id,
        "name": profile.name,
        "description": profile.description,
        "os_targets": [profile.os],
        "artifact_count": len(artifacts),
        "artifacts": [
            {
                "label": artifact.label,
                "remote_path": artifact.remote_path,
                "notes": artifact.notes,
            }
            for artifact in artifacts
        ],
        "source": "custom",
    }


def builtin_profile_catalog_artifact_ids(profile_id: str) -> list[str]:
    """Catalog artifact ids referenced by a built-in YAML profile (preserves order)."""
    from .acquisition_profiles import _load_raw_profiles

    raw_profiles = _load_raw_profiles()
    raw = raw_profiles.get(profile_id)
    if not isinstance(raw, dict):
        raise CollectionProfileValidationError(
            "invalid_source", f"Unknown built-in profile {profile_id}."
        )
    refs = raw.get("catalog_artifacts") or []
    if not isinstance(refs, list) or not refs:
        raise CollectionProfileValidationError(
            "invalid_source",
            f"Built-in profile {profile_id} has no catalog artifacts.",
        )
    ids: list[str] = []
    for ref in refs:
        ids.append(parse_profile_catalog_ref(ref).artifact_id)
    return ids


def builtin_profile_os(profile_id: str) -> str:
    from .acquisition_profiles import _load_raw_profiles

    raw = _load_raw_profiles().get(profile_id)
    if not isinstance(raw, dict):
        raise CollectionProfileValidationError(
            "invalid_source", f"Unknown built-in profile {profile_id}."
        )
    targets = raw.get("os_targets") or []
    if not targets:
        raise CollectionProfileValidationError(
            "invalid_source",
            f"Built-in profile {profile_id} has no os_targets.",
        )
    os_name = _normalize_os(str(targets[0]))
    if os_name not in VALID_OS:
        raise CollectionProfileValidationError(
            "invalid_source",
            f"Built-in profile {profile_id} os is not supported for custom profiles.",
        )
    return os_name


def validate_clone_payload(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise CollectionProfileValidationError(
            "invalid_body", "Request body must be a JSON object."
        )
    _reject_unknown_fields(data, CLONE_FIELDS)
    source = str(data.get("source") or "").strip().lower()
    if source not in ("builtin", "custom"):
        raise CollectionProfileValidationError(
            "invalid_source",
            "source must be builtin or custom.",
        )
    name = _validate_name(data.get("name"))
    if source == "builtin":
        profile_id = str(data.get("profile_id") or "").strip()
        if not profile_id:
            raise CollectionProfileValidationError(
                "invalid_source",
                "profile_id is required when source is builtin.",
            )
        builtin = get_profile(profile_id)
        if builtin is None:
            raise CollectionProfileValidationError(
                "invalid_source",
                f"Unknown built-in profile {profile_id}.",
            )
        return {
            "source": "builtin",
            "profile_id": profile_id,
            "name": name,
            "os": builtin_profile_os(profile_id),
            "artifact_ids": builtin_profile_catalog_artifact_ids(profile_id),
            "custom_paths": [],
            "description": builtin.description,
        }
    raw_id = data.get("id")
    if raw_id is None:
        raise CollectionProfileValidationError(
            "invalid_source", "id is required when source is custom."
        )
    try:
        custom_id = int(raw_id)
    except (TypeError, ValueError) as exc:
        raise CollectionProfileValidationError("invalid_source", "id must be an integer.") from exc
    return {
        "source": "custom",
        "custom_id": custom_id,
        "name": name,
    }


def save_collection_profile(
    organization: Organization,
    user: User,
    *,
    validated: dict[str, Any],
    existing: CollectionProfile | None = None,
) -> CollectionProfile:
    name = validated.get("name") or (existing.name if existing else "")
    os_name = validated.get("os") or (existing.os if existing else "")
    exclude_id = existing.id if existing else None
    if active_name_conflict(organization, name=name, os_name=os_name, exclude_id=exclude_id):
        raise CollectionProfileValidationError(
            "duplicate_name",
            "A profile with this name already exists for this organization and OS.",
        )

    if existing is None:
        if not name:
            raise CollectionProfileValidationError("invalid_name", "name is required.")
        profile = CollectionProfile(
            organization=organization,
            name=name,
            description=validated.get("description", ""),
            os=os_name,
            artifact_ids=validated["artifact_ids"],
            custom_paths=validated["custom_paths"],
            created_by=user,
            updated_by=user,
        )
    else:
        profile = existing
        if "name" in validated:
            profile.name = validated["name"]
        if "description" in validated:
            profile.description = validated["description"]
        profile.artifact_ids = validated["artifact_ids"]
        profile.custom_paths = validated["custom_paths"]
        profile.updated_by = user

    try:
        profile.save()
    except IntegrityError as exc:
        raise CollectionProfileValidationError(
            "duplicate_name",
            "A profile with this name already exists for this organization and OS.",
        ) from exc
    return profile


def audit_profile_details(profile: CollectionProfile, **extra: Any) -> dict[str, Any]:
    details: dict[str, Any] = {
        "profile_id": profile.public_id,
        "profile_db_id": profile.id,
        "name": profile.name,
        "os": profile.os,
        "artifact_ids": list(profile.artifact_ids or []),
        "custom_path_count": len(profile.custom_paths or []),
    }
    details.update(extra)
    return details
