#!/usr/bin/env python3
"""Schema-validate OCSF field catalogs and check drift against example fixtures.

Usage (from repo root):
  python3 scripts/check_ocsf_catalog_drift.py

Exit codes:
  0 — all catalogs schema-valid and drift-clean
  1 — schema or drift failure
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

try:
    import jsonschema
except ImportError:
    print("error: jsonschema is required (pip install jsonschema)", file=sys.stderr)
    sys.exit(1)

ROOT = Path(__file__).resolve().parents[1]
PARSERS_ROOT = ROOT / "backend" / "processor" / "parsers"
SCHEMA_PATH = ROOT / "spec" / "spec-schema-ocsf-field-catalog.schema.json"
CATALOG_FILENAME = "ocsf_catalog.yaml"


def flatten_paths(value: Any, prefix: str = "") -> set[str]:
    """Flatten a JSON-like value to dot paths, skipping numeric array indices."""
    paths: set[str] = set()
    if isinstance(value, dict):
        if prefix:
            paths.add(prefix)
        for key, child in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            paths |= flatten_paths(child, child_prefix)
    elif isinstance(value, list):
        if prefix:
            paths.add(prefix)
        for item in value:
            paths |= flatten_paths(item, prefix)
    else:
        if prefix:
            paths.add(prefix)
    return paths


def _list_has_path(items: list[Any], remaining: list[str]) -> bool:
    for item in items:
        if _value_has_path(item, remaining):
            return True
    return False


def _value_has_path(value: Any, parts: list[str]) -> bool:
    if not parts:
        return True
    if isinstance(value, list):
        return _list_has_path(value, parts)
    if not isinstance(value, dict):
        return False
    head, *tail = parts
    if head not in value:
        return False
    return _value_has_path(value[head], tail)


def declared_absolute_paths(catalog: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Return (all_declared, required_declared) absolute event-root paths."""
    all_paths: set[str] = set()
    required: set[str] = set()

    for group in catalog.get("objects") or []:
        if not isinstance(group, dict):
            continue
        name = group.get("name")
        if not isinstance(name, str):
            continue
        for field in group.get("fields") or []:
            if not isinstance(field, dict):
                continue
            rel = field.get("path")
            if not isinstance(rel, str):
                continue
            abs_path = f"{name}.{rel}"
            all_paths.add(abs_path)
            if field.get("required") is True:
                required.add(abs_path)

    for field in catalog.get("unmapped") or []:
        if not isinstance(field, dict):
            continue
        rel = field.get("path")
        if not isinstance(rel, str):
            continue
        abs_path = f"unmapped.{rel}"
        all_paths.add(abs_path)
        if field.get("required") is True:
            required.add(abs_path)

    for field in catalog.get("uploader_fields") or []:
        if not isinstance(field, dict):
            continue
        rel = field.get("path")
        if not isinstance(rel, str):
            continue
        all_paths.add(rel)
        if field.get("required") is True:
            required.add(rel)

    return all_paths, required


def object_roots(catalog: dict[str, Any]) -> set[str]:
    roots = {"unmapped"}
    for group in catalog.get("objects") or []:
        if isinstance(group, dict) and isinstance(group.get("name"), str):
            roots.add(group["name"])
    return roots


def compile_patterns(catalog: dict[str, Any]) -> list[re.Pattern[str]]:
    patterns: list[re.Pattern[str]] = []
    for raw in catalog.get("dynamic_key_patterns") or []:
        if isinstance(raw, str) and raw:
            patterns.append(re.compile(raw))
    return patterns


def is_declared_or_dynamic(
    path: str,
    declared: set[str],
    patterns: list[re.Pattern[str]],
) -> bool:
    if path in declared:
        return True
    # Allow parent object roots and nested children under declared prefixes.
    for declared_path in declared:
        if path == declared_path or path.startswith(declared_path + "."):
            return True
        # Declared nested field covers intermediate parents (actor for actor.user.name).
        if declared_path.startswith(path + "."):
            return True
    return any(pattern.search(path) for pattern in patterns)


def check_catalog(catalog_path: Path, schema: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    try:
        catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [f"{catalog_path}: cannot load YAML: {exc}"]

    if not isinstance(catalog, dict):
        return [f"{catalog_path}: catalog must be a mapping"]

    artifact = catalog.get("artifact_type", catalog_path.parent.name)
    try:
        jsonschema.validate(instance=catalog, schema=schema)
    except jsonschema.ValidationError as exc:
        errors.append(f"{artifact}: schema validation failed: {exc.message}")
        return errors

    examples = catalog.get("examples") or []
    samples: list[dict[str, Any]] = []
    for rel in examples:
        if not isinstance(rel, str):
            errors.append(f"{artifact}: invalid examples entry {rel!r}")
            continue
        sample_path = (catalog_path.parent / rel).resolve()
        try:
            sample_path.relative_to(PARSERS_ROOT.resolve())
        except ValueError:
            errors.append(f"{artifact}: example path escapes parsers root: {rel}")
            continue
        if not sample_path.is_file():
            errors.append(f"{artifact}: missing example fixture: {rel}")
            continue
        try:
            sample = json.loads(sample_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{artifact}: cannot load example {rel}: {exc}")
            continue
        if not isinstance(sample, dict):
            errors.append(f"{artifact}: example {rel} must be a JSON object")
            continue
        samples.append(sample)

    if not samples:
        errors.append(f"{artifact}: no usable example fixtures")
        return errors

    declared, required = declared_absolute_paths(catalog)
    patterns = compile_patterns(catalog)

    for req_path in sorted(required):
        if not any(_value_has_path(sample, req_path.split(".")) for sample in samples):
            errors.append(f"{artifact}: required path {req_path!r} missing from all examples")

    roots = object_roots(catalog)
    for sample in samples:
        sample_paths = flatten_paths(sample)
        for path in sorted(sample_paths):
            top = path.split(".", 1)[0]
            if top not in roots:
                continue
            if not is_declared_or_dynamic(path, declared, patterns):
                errors.append(
                    f"{artifact}: undeclared sample key {path!r} "
                    f"(not in catalog and no dynamic_key_patterns match)"
                )

    return errors


def main() -> int:
    if not SCHEMA_PATH.is_file():
        print(f"error: schema not found: {SCHEMA_PATH}", file=sys.stderr)
        return 1
    if not PARSERS_ROOT.is_dir():
        print(f"error: parsers root not found: {PARSERS_ROOT}", file=sys.stderr)
        return 1

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    catalogs = sorted(PARSERS_ROOT.rglob(CATALOG_FILENAME))
    if not catalogs:
        print(f"error: no {CATALOG_FILENAME} files under {PARSERS_ROOT}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    for catalog_path in catalogs:
        all_errors.extend(check_catalog(catalog_path, schema))

    if all_errors:
        print("OCSF catalog drift check FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"OCSF catalog drift check passed ({len(catalogs)} catalogs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
