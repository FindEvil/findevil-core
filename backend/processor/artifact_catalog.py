"""Load and validate the built-in acquisition artifact catalog."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .falcon_acquire import validate_remote_path

_CATALOG_PATH = Path(__file__).resolve().parent / "artifact_catalog.yaml"

CATEGORIES = (
    "file_system",
    "registry",
    "event_logs",
    "execution",
    "persistence",
    "browser",
    "user_activity",
    "logs",
    "network",
)

VALID_OS = frozenset({"windows", "macos"})


@dataclass(frozen=True)
class CatalogPathEntry:
    label: str
    remote_path: str
    notes: str = ""


@dataclass(frozen=True)
class CatalogArtifact:
    id: str
    name: str
    description: str
    os: str
    category: str
    paths: tuple[CatalogPathEntry, ...] = ()
    supporting_paths: tuple[CatalogPathEntry, ...] = ()


def _normalize_os(os_value: str) -> str:
    value = (os_value or "").strip().lower()
    if value in ("windows", "win"):
        return "windows"
    if value in ("macos", "mac", "darwin", "osx"):
        return "macos"
    return value


def _parse_path_entry(raw: dict[str, Any], artifact_id: str) -> CatalogPathEntry:
    label = str(raw.get("label") or "").strip()
    remote_path = str(raw.get("remote_path") or "").strip()
    if not label or not remote_path:
        raise ValueError(f"artifact {artifact_id}: path entry requires label and remote_path")
    path_err = validate_remote_path(remote_path)
    if path_err:
        raise ValueError(f"artifact {artifact_id}: invalid path for {label}: {path_err}")
    return CatalogPathEntry(
        label=label,
        remote_path=remote_path,
        notes=str(raw.get("notes") or "").strip(),
    )


def _parse_artifact(raw: dict[str, Any]) -> CatalogArtifact:
    art_id = str(raw.get("id") or "").strip()
    if not art_id:
        raise ValueError("catalog artifact missing id")
    os_name = _normalize_os(str(raw.get("os") or ""))
    if os_name not in VALID_OS:
        raise ValueError(f"artifact {art_id}: unknown os {raw.get('os')!r}")
    category = str(raw.get("category") or "").strip()
    if category not in CATEGORIES:
        raise ValueError(f"artifact {art_id}: unknown category {category!r}")

    paths = tuple(
        _parse_path_entry(entry, art_id)
        for entry in (raw.get("paths") or [])
        if isinstance(entry, dict)
    )
    supporting = tuple(
        _parse_path_entry(entry, art_id)
        for entry in (raw.get("supporting_paths") or [])
        if isinstance(entry, dict)
    )
    if not paths:
        raise ValueError(f"artifact {art_id}: no primary paths")
    return CatalogArtifact(
        id=art_id,
        name=str(raw.get("name") or art_id).strip(),
        description=str(raw.get("description") or "").strip(),
        os=os_name,
        category=category,
        paths=paths,
        supporting_paths=supporting,
    )


def _load_catalog_file() -> tuple[tuple[str, ...], dict[str, CatalogArtifact]]:
    with _CATALOG_PATH.open(encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    categories_raw = data.get("categories") or []
    if not isinstance(categories_raw, list):
        raise ValueError("artifact_catalog.yaml: categories must be a list")
    categories = tuple(str(item).strip() for item in categories_raw if str(item).strip())
    for category in categories:
        if category not in CATEGORIES:
            raise ValueError(f"artifact_catalog.yaml: unknown category {category!r}")

    artifacts_raw = data.get("artifacts") or []
    if not isinstance(artifacts_raw, list):
        raise ValueError("artifact_catalog.yaml: artifacts must be a list")

    artifacts: dict[str, CatalogArtifact] = {}
    path_owner: dict[tuple[str, str], str] = {}
    for raw in artifacts_raw:
        if not isinstance(raw, dict):
            continue
        artifact = _parse_artifact(raw)
        if artifact.id in artifacts:
            raise ValueError(f"artifact_catalog.yaml: duplicate id {artifact.id}")
        artifacts[artifact.id] = artifact
        for entry in (*artifact.paths, *artifact.supporting_paths):
            key = (entry.label, entry.remote_path)
            if key in path_owner:
                raise ValueError(
                    f"artifact_catalog.yaml: path {entry.label!r} belongs to both "
                    f"{path_owner[key]} and {artifact.id}"
                )
            path_owner[key] = artifact.id
    if not artifacts:
        raise ValueError("artifact_catalog.yaml: no artifacts defined")
    return categories, artifacts


@lru_cache(maxsize=1)
def _catalog_state() -> tuple[tuple[str, ...], dict[str, CatalogArtifact]]:
    return _load_catalog_file()


def list_catalog_categories() -> list[str]:
    categories, _ = _catalog_state()
    return list(categories)


def list_catalog(os_filter: str | None = None) -> list[CatalogArtifact]:
    _, artifacts = _catalog_state()
    items = list(artifacts.values())
    if not os_filter:
        return sorted(items, key=lambda item: item.id)
    normalized = _normalize_os(os_filter)
    return sorted(
        (item for item in items if item.os == normalized),
        key=lambda item: item.id,
    )


def get_catalog_artifact(artifact_id: str) -> CatalogArtifact | None:
    _, artifacts = _catalog_state()
    return artifacts.get(artifact_id)


def catalog_artifact_to_profile_artifacts(artifact_id: str) -> list[Any]:
    """Primary paths then supporting paths in catalog order."""
    from .acquisition_profiles import ProfileArtifact

    artifact = get_catalog_artifact(artifact_id)
    if artifact is None:
        raise ValueError(f"unknown catalog artifact {artifact_id}")
    rows: list[ProfileArtifact] = []
    for entry in (*artifact.paths, *artifact.supporting_paths):
        rows.append(
            ProfileArtifact(
                label=entry.label,
                remote_path=entry.remote_path,
                notes=entry.notes,
            )
        )
    return rows


def catalog_to_dict(artifact: CatalogArtifact) -> dict[str, Any]:
    path_count = len(artifact.paths) + len(artifact.supporting_paths)

    def _path_dict(entry: CatalogPathEntry) -> dict[str, str]:
        return {
            "label": entry.label,
            "remote_path": entry.remote_path,
            "notes": entry.notes,
        }

    return {
        "id": artifact.id,
        "name": artifact.name,
        "description": artifact.description,
        "os": artifact.os,
        "category": artifact.category,
        "paths": [_path_dict(entry) for entry in artifact.paths],
        "supporting_paths": [_path_dict(entry) for entry in artifact.supporting_paths],
        "file_count": path_count,
    }


def clear_catalog_cache() -> None:
    _catalog_state.cache_clear()


@dataclass(frozen=True)
class ProfileCatalogRef:
    artifact_id: str
    include_primary: bool = True
    include_supporting: bool = True
    primary_notes: dict[str, str] = field(default_factory=dict)


def parse_profile_catalog_ref(raw: Any) -> ProfileCatalogRef:
    if isinstance(raw, str):
        return ProfileCatalogRef(artifact_id=raw.strip())
    if not isinstance(raw, dict):
        raise ValueError("catalog_artifacts entry must be a string id or mapping")
    art_id = str(raw.get("id") or "").strip()
    if not art_id:
        raise ValueError("catalog_artifacts mapping requires id")
    primary_notes_raw = raw.get("primary_notes") or {}
    primary_notes: dict[str, str] = {}
    if isinstance(primary_notes_raw, dict):
        primary_notes = {str(k): str(v) for k, v in primary_notes_raw.items()}
    return ProfileCatalogRef(
        artifact_id=art_id,
        include_primary=bool(raw.get("include_primary", True)),
        include_supporting=bool(raw.get("include_supporting", True)),
        primary_notes=primary_notes,
    )


def resolve_profile_catalog_refs(refs: list[Any]) -> list[Any]:
    from .acquisition_profiles import ProfileArtifact

    _, artifacts = _catalog_state()
    rows: list[ProfileArtifact] = []
    for raw_ref in refs:
        ref = parse_profile_catalog_ref(raw_ref)
        artifact = artifacts.get(ref.artifact_id)
        if artifact is None:
            raise ValueError(f"Profile references unknown catalog artifact {ref.artifact_id}")
        if ref.include_primary:
            for entry in artifact.paths:
                notes = ref.primary_notes.get(entry.label, entry.notes)
                rows.append(ProfileArtifact(entry.label, entry.remote_path, notes))
        if ref.include_supporting:
            for entry in artifact.supporting_paths:
                rows.append(ProfileArtifact(entry.label, entry.remote_path, entry.notes))
    return rows
