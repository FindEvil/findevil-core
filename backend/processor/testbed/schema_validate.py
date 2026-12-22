"""Load and validate testbed-results.json against the JSON Schema contract."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

import jsonschema
from jsonschema import Draft202012Validator


def _repo_root() -> Path:
    # backend/processor/testbed/schema_validate.py → repo root
    return Path(__file__).resolve().parents[3]


def default_schema_path() -> Path:
    bundled = Path(__file__).resolve().parent / "schemas" / "testbed_results.schema.json"
    if bundled.is_file():
        return bundled
    return _repo_root() / "spec" / "spec-schema-testbed-results.schema.json"


@lru_cache(maxsize=4)
def load_schema(schema_path: Optional[str] = None) -> dict[str, Any]:
    path = Path(schema_path) if schema_path else default_schema_path()
    return json.loads(path.read_text(encoding="utf-8"))


def validate_results(results: dict[str, Any], schema: dict[str, Any] | None = None) -> list[str]:
    doc = schema or load_schema()
    validator = Draft202012Validator(doc)
    return [
        f"{'/'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(results), key=lambda e: list(e.path))
    ]


def assert_valid(results: dict[str, Any], schema: dict[str, Any] | None = None) -> None:
    errors = validate_results(results, schema)
    if errors:
        raise jsonschema.ValidationError(errors[0])
