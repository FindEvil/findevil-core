"""Fail the run if results contain anything outside the content-free schema."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from processor.testbed.sanitize import (
    is_allowed_cluster_description,
    is_allowed_failure_detail,
    is_allowed_structural_note,
)
from processor.testbed.schema_validate import load_schema, validate_results

_PATHISH_RE = re.compile(
    r"(?i)(/Users/|/home/|/Volumes/|/corpus/|/tmp/|/var/folders/|"
    r"[A-Za-z]:\\|\\\\|media/contoso|/app/)"
)
_TRACE_RE = re.compile(r"(?i)(traceback \(most recent|File \".+\", line \d+)")
_FORBIDDEN_KEYS = frozenset(
    {
        "file_name",
        "filename",
        "file_path",
        "path",
        "paths",
        "basename",
        "traceback",
        "stack",
        "exc_info",
        "parsed_data",
        "message",
        "error_message",
        "stdout",
        "stderr",
    }
)

# structural_signature may be "parse / exception=ValueError / invalid header"
_ERROR_CLASS_PARTS = frozenset(
    {"parse", "unsupported", "timeout", "io", "transient", "unknown", ""}
)


class LeakCheckError(ValueError):
    """Raised when results fail schema or content leak rules."""


def leak_check(results: dict[str, Any], *, schema_path: Path | None = None) -> None:
    schema = load_schema(schema_path)
    errors = validate_results(results, schema)
    if errors:
        raise LeakCheckError("schema validation failed: " + "; ".join(errors[:5]))

    bad: list[str] = []
    _walk(results, path="$", bad=bad)
    _check_structural_vocabulary(results, bad=bad)
    if bad:
        raise LeakCheckError("content leak detected: " + "; ".join(bad[:8]))


def _check_structural_vocabulary(results: dict[str, Any], *, bad: list[str]) -> None:
    for i, row in enumerate(results.get("files") or []):
        for j, note in enumerate(row.get("structural_notes") or []):
            if not is_allowed_structural_note(str(note)):
                bad.append(f"non-allowlisted structural_note at $.files[{i}].structural_notes[{j}]")
        for key in ("failure_detail", "sanitized_stderr_tail"):
            detail = str(row.get(key) or "")
            if detail and not is_allowed_failure_detail(detail):
                bad.append(f"unsafe {key} at $.files[{i}]")
    for i, cluster in enumerate(results.get("clusters") or []):
        sig = str(cluster.get("structural_signature") or "")
        if not _signature_allowed(sig):
            bad.append(f"non-allowlisted structural_signature at $.clusters[{i}]")
        desc = str(cluster.get("description") or "")
        if not is_allowed_cluster_description(desc):
            bad.append(f"non-allowlisted description at $.clusters[{i}]")
        for key in ("failure_detail", "sanitized_stderr_tail"):
            detail = str(cluster.get(key) or "")
            if detail and not is_allowed_failure_detail(detail):
                bad.append(f"unsafe {key} at $.clusters[{i}]")


def _signature_allowed(sig: str) -> bool:
    if not sig:
        return False
    for part in sig.split(" / "):
        part = part.strip()
        if part in _ERROR_CLASS_PARTS:
            continue
        if not is_allowed_structural_note(part):
            return False
    return True


def _walk(node: Any, *, path: str, bad: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _FORBIDDEN_KEYS:
                bad.append(f"forbidden key {path}.{key}")
            child = f"{path}.{key}"
            _walk(value, path=child, bad=bad)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _walk(value, path=f"{path}[{i}]", bad=bad)
    elif isinstance(node, str):
        if _PATHISH_RE.search(node):
            bad.append(f"path-like string at {path}")
        if _TRACE_RE.search(node):
            bad.append(f"traceback-like string at {path}")
        if "\n" in node or "\r" in node:
            bad.append(f"multiline string at {path}")
