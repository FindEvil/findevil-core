"""Filesystem discovery and validation for OCSF field catalogs."""

from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings

logger = logging.getLogger(__name__)

CATALOG_FILENAME = "ocsf_catalog.yaml"
BUNDLED_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "ocsf_field_catalog.schema.json"
REQUIRED_CATALOG_KEYS = (
    "artifact_type",
    "title",
    "ocsf_version",
    "classes",
    "objects",
    "unmapped",
    "uploader_fields",
    "examples",
)

# REQ-011 v1 coverage — known OCSF-emitting artifact types.
KNOWN_OCSF_EMITTERS: frozenset[str] = frozenset(
    {
        "mft",
        "usnjrnl",
        "shellbags",
        "prefetch",
        "console_history",
        "mplog",
        "ual",
        "evtx",
        "logfile",
        "browser_activity",
        "activities_cache",
        "mpenginedb",
        "memory",
        "iis",
    }
)


class CatalogError(Exception):
    """Catalog load/validation failure with a machine-readable code."""

    def __init__(self, code: str, detail: str, artifact_type: str | None = None):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.artifact_type = artifact_type

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code, "detail": self.detail}
        if self.artifact_type is not None:
            body["artifact_type"] = self.artifact_type
        return body


@dataclass(frozen=True)
class CatalogLoadResult:
    artifact_type: str
    path: Path
    document: dict[str, Any]


def parsers_root() -> Path:
    return Path(settings.BASE_DIR) / "processor" / "parsers"


def schema_path() -> Path | None:
    """Resolve the normative JSON Schema when available.

    Prefer the bundled copy under processor/schemas (present in Docker images
    that only copy backend/). Fall back to repo-root spec/ for local checkouts.
    """
    candidates = [
        BUNDLED_SCHEMA_PATH,
        Path(settings.BASE_DIR).parent / "spec" / "spec-schema-ocsf-field-catalog.schema.json",
        Path(settings.BASE_DIR) / "spec" / "spec-schema-ocsf-field-catalog.schema.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _load_schema() -> dict[str, Any]:
    path = schema_path()
    if path is None:
        raise CatalogError(
            "catalog_unreadable",
            "OCSF catalog JSON Schema not found (bundled schemas/ or repo spec/).",
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CatalogError(
            "catalog_unreadable",
            f"Unable to read catalog schema: {exc}",
        ) from exc
    except json.JSONDecodeError as exc:
        raise CatalogError(
            "catalog_unreadable",
            f"Invalid catalog schema JSON: {exc}",
        ) from exc


def _validate_catalog_structure(document: dict[str, Any], artifact_type: str | None = None) -> None:
    """Lightweight structural checks that do not require jsonschema."""
    missing = [key for key in REQUIRED_CATALOG_KEYS if key not in document]
    if missing:
        raise CatalogError(
            "catalog_invalid",
            f"Catalog missing required keys: {', '.join(missing)}",
            artifact_type=artifact_type,
        )
    if not isinstance(document.get("classes"), list) or not document["classes"]:
        raise CatalogError(
            "catalog_invalid",
            "Catalog classes must be a non-empty list.",
            artifact_type=artifact_type,
        )
    if not isinstance(document.get("examples"), list) or not document["examples"]:
        raise CatalogError(
            "catalog_invalid",
            "Catalog examples must be a non-empty list.",
            artifact_type=artifact_type,
        )


def _import_jsonschema():
    """Import jsonschema or return None when the package is not installed."""
    try:
        import jsonschema
    except ImportError:
        return None
    return jsonschema


def validate_catalog_document(
    document: Any,
    artifact_type: str | None = None,
    *,
    require_jsonschema: bool = False,
) -> None:
    """Validate a catalog dict.

    Always runs structural checks. Full JSON Schema validation runs when the
    ``jsonschema`` package and schema file are available. API serving uses
    ``require_jsonschema=False`` so catalogs still load before an image rebuild
    installs the dependency; CI drift gate enforces full schema validation.
    """
    if not isinstance(document, dict):
        raise CatalogError(
            "catalog_invalid",
            "Catalog document must be a mapping/object.",
            artifact_type=artifact_type,
        )
    _validate_catalog_structure(document, artifact_type=artifact_type)

    jsonschema = _import_jsonschema()
    if jsonschema is None:
        if require_jsonschema:
            raise CatalogError(
                "catalog_invalid",
                "jsonschema package is required to validate OCSF catalogs.",
                artifact_type=artifact_type,
            )
        logger.warning(
            "jsonschema not installed; serving OCSF catalog %s with structural "
            "checks only. Rebuild the backend image or pip install jsonschema.",
            artifact_type or document.get("artifact_type"),
        )
        return

    try:
        schema = _load_schema()
    except CatalogError:
        if require_jsonschema:
            raise
        logger.warning(
            "OCSF catalog schema file missing; serving catalog %s with structural checks only.",
            artifact_type or document.get("artifact_type"),
        )
        return

    try:
        jsonschema.validate(instance=document, schema=schema)
    except jsonschema.ValidationError as exc:
        raise CatalogError(
            "catalog_invalid",
            f"Catalog failed JSON Schema validation: {exc.message}",
            artifact_type=artifact_type,
        ) from exc


def discover_catalog_paths(root: Path | None = None) -> list[Path]:
    """Walk parsers tree for ocsf_catalog.yaml files."""
    base = root if root is not None else parsers_root()
    if not base.is_dir():
        return []
    found: list[Path] = []
    for path in base.rglob(CATALOG_FILENAME):
        if path.is_file():
            found.append(path)
    return sorted(found)


def load_catalog_file(path: Path) -> CatalogLoadResult:
    """Load and schema-validate one catalog YAML file."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CatalogError(
            "catalog_unreadable",
            f"Unable to read catalog file: {exc}",
        ) from exc

    try:
        document = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise CatalogError(
            "catalog_invalid",
            f"Catalog YAML parse error: {exc}",
        ) from exc

    if not isinstance(document, dict):
        raise CatalogError(
            "catalog_invalid",
            "Catalog document must be a YAML mapping/object.",
        )

    artifact_type = document.get("artifact_type")
    if not isinstance(artifact_type, str) or not artifact_type:
        raise CatalogError(
            "catalog_invalid",
            "Catalog missing artifact_type.",
        )

    # API path: do not hard-fail when jsonschema is not yet installed in the
    # running image; CI drift gate still enforces full schema validation.
    validate_catalog_document(document, artifact_type=artifact_type, require_jsonschema=False)
    return CatalogLoadResult(
        artifact_type=artifact_type,
        path=path.resolve(),
        document=document,
    )


def load_registry(root: Path | None = None) -> dict[str, CatalogLoadResult]:
    """Load all discoverable catalogs keyed by artifact_type."""
    registry: dict[str, CatalogLoadResult] = {}
    for path in discover_catalog_paths(root):
        result = load_catalog_file(path)
        if result.artifact_type in registry:
            raise CatalogError(
                "catalog_invalid",
                f"Duplicate artifact_type {result.artifact_type!r} in catalog registry.",
                artifact_type=result.artifact_type,
            )
        registry[result.artifact_type] = result
    return registry


def summarize_catalog(document: dict[str, Any], status: str = "ok") -> dict[str, Any]:
    class_uids: list[int] = []
    for entry in document.get("classes") or []:
        if isinstance(entry, dict) and isinstance(entry.get("class_uid"), int):
            uid = entry["class_uid"]
            if uid not in class_uids:
                class_uids.append(uid)
    summary: dict[str, Any] = {
        "artifact_type": document.get("artifact_type"),
        "title": document.get("title"),
        "ocsf_version": document.get("ocsf_version"),
        "class_uids": class_uids,
        "catalog_status": status,
    }
    if document.get("documentation_md"):
        summary["documentation_md"] = document["documentation_md"]
    return summary


_CATALOG_CACHE: dict[
    str,
    tuple[
        tuple[tuple[str, int], ...],
        list[dict[str, Any]],
        dict[str, dict[str, Any]],
        dict[str, CatalogError],
    ],
] = {}


def _load_default_catalog_cache() -> tuple[
    list[dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, CatalogError],
]:
    paths = discover_catalog_paths(None)
    sig = tuple((str(p), p.stat().st_mtime_ns if p.exists() else -1) for p in paths)
    cached = _CATALOG_CACHE.get("default")
    if cached is not None and cached[0] == sig:
        return cached[1], cached[2], cached[3]

    summaries: list[dict[str, Any]] = []
    registry: dict[str, dict[str, Any]] = {}
    load_errors: dict[str, CatalogError] = {}
    seen: set[str] = set()
    for path in paths:
        try:
            loaded = load_catalog_file(path)
            summaries.append(summarize_catalog(loaded.document, status="ok"))
            registry[loaded.artifact_type] = loaded.document
            seen.add(loaded.artifact_type)
        except CatalogError as exc:
            artifact_type = exc.artifact_type
            if artifact_type:
                load_errors[artifact_type] = exc
                summaries.append(
                    {
                        "artifact_type": artifact_type,
                        "catalog_status": "invalid",
                        "error": exc.detail,
                    }
                )
                seen.add(artifact_type)
            else:
                inferred = path.parent.name.lower().replace("-", "_")
                summaries.append(
                    {
                        "artifact_type": inferred,
                        "catalog_status": "invalid",
                        "error": exc.detail,
                    }
                )
                seen.add(inferred)

    for artifact_type in sorted(KNOWN_OCSF_EMITTERS):
        if artifact_type not in seen:
            summaries.append(
                {
                    "artifact_type": artifact_type,
                    "catalog_status": "missing",
                    "error": f"No {CATALOG_FILENAME} found for artifact_type {artifact_type}.",
                }
            )

    summaries.sort(key=lambda item: item.get("artifact_type") or "")
    _CATALOG_CACHE["default"] = (sig, summaries, registry, load_errors)
    return summaries, registry, load_errors


def list_catalog_summaries(root: Path | None = None) -> list[dict[str, Any]]:
    """Build list summaries including missing known emitters."""
    if root is None:
        summaries, _, _ = _load_default_catalog_cache()
        return copy.deepcopy(summaries)

    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    for path in discover_catalog_paths(root):
        try:
            loaded = load_catalog_file(path)
            results.append(summarize_catalog(loaded.document, status="ok"))
            seen.add(loaded.artifact_type)
        except CatalogError as exc:
            # Best-effort: surface invalid catalogs when artifact_type is known.
            artifact_type = exc.artifact_type
            if artifact_type:
                results.append(
                    {
                        "artifact_type": artifact_type,
                        "catalog_status": "invalid",
                        "error": exc.detail,
                    }
                )
                seen.add(artifact_type)
            else:
                # Infer from parent directory name as a last resort.
                inferred = path.parent.name.lower().replace("-", "_")
                results.append(
                    {
                        "artifact_type": inferred,
                        "catalog_status": "invalid",
                        "error": exc.detail,
                    }
                )
                seen.add(inferred)

    for artifact_type in sorted(KNOWN_OCSF_EMITTERS):
        if artifact_type not in seen:
            results.append(
                {
                    "artifact_type": artifact_type,
                    "catalog_status": "missing",
                    "error": f"No {CATALOG_FILENAME} found for artifact_type {artifact_type}.",
                }
            )

    results.sort(key=lambda item: item.get("artifact_type") or "")
    return results


def get_catalog_document(artifact_type: str, root: Path | None = None) -> dict[str, Any]:
    """Return a full catalog document or raise CatalogError / KeyError semantics."""
    if not isinstance(artifact_type, str) or not artifact_type:
        raise CatalogError(
            "artifact_not_found",
            "Unknown artifact_type.",
            artifact_type=artifact_type or "",
        )

    if root is None:
        _, registry_docs, load_errors = _load_default_catalog_cache()
        if artifact_type in registry_docs:
            return copy.deepcopy(registry_docs[artifact_type])
        if artifact_type in load_errors:
            raise load_errors[artifact_type]
        if artifact_type in KNOWN_OCSF_EMITTERS:
            raise CatalogError(
                "catalog_missing",
                f"No {CATALOG_FILENAME} found for artifact_type {artifact_type}.",
                artifact_type=artifact_type,
            )
        raise CatalogError(
            "artifact_not_found",
            f"Unknown artifact_type {artifact_type}.",
            artifact_type=artifact_type,
        )

    registry: dict[str, CatalogLoadResult] = {}
    load_errors: dict[str, CatalogError] = {}
    for path in discover_catalog_paths(root):
        try:
            loaded = load_catalog_file(path)
            registry[loaded.artifact_type] = loaded
        except CatalogError as exc:
            if exc.artifact_type:
                load_errors[exc.artifact_type] = exc

    if artifact_type in registry:
        return registry[artifact_type].document

    if artifact_type in load_errors:
        raise load_errors[artifact_type]

    if artifact_type in KNOWN_OCSF_EMITTERS:
        raise CatalogError(
            "catalog_missing",
            f"No {CATALOG_FILENAME} found for artifact_type {artifact_type}.",
            artifact_type=artifact_type,
        )

    raise CatalogError(
        "artifact_not_found",
        f"Unknown artifact_type {artifact_type}.",
        artifact_type=artifact_type,
    )
