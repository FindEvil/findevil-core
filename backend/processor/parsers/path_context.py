"""Resolve case/system folder names from evidence and parser output paths."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

_CASE_SYSTEM_OVERRIDE: ContextVar[tuple[str | None, str | None] | None] = ContextVar(
    "_CASE_SYSTEM_OVERRIDE", default=None
)


@contextmanager
def override_case_system_context(
    *, case_name: str | None = None, system_name: str | None = None
) -> Iterator[None]:
    """Override ES (case_name, system_name) returned by ``extract_case_system_from_paths``."""
    token = _CASE_SYSTEM_OVERRIDE.set((case_name, system_name))
    try:
        yield
    finally:
        _CASE_SYSTEM_OVERRIDE.reset(token)


def extract_raw_case_system_from_paths(
    input_file: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[str, str]:
    """
    Return raw on-disk (case_folder_path, system_folder_path) from paths.

    Prefer ``output_dir`` (the system's media folder: media/<org>/<system>).
    Fall back to ``input_file`` when it contains a ``media`` segment.
    """
    for path in (output_dir, input_file):
        if path is None:
            continue
        parts = path.parts
        if "media" not in parts:
            continue
        idx = parts.index("media")
        if len(parts) > idx + 2:
            return parts[idx + 1], parts[idx + 2]
    if output_dir is not None and output_dir.parts:
        parts = output_dir.parts
        if len(parts) >= 2:
            return parts[-2], parts[-1]
    return "unknown", "unknown"


def extract_case_system_from_paths(
    input_file: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[str, str]:
    """
    Return (case_name, system_name) for Elasticsearch documents and aliases.

    Honors an active ``override_case_system_context`` when set (e.g. by parse
    workers using the canonical hostname extracted from registry); otherwise
    falls back to ``extract_raw_case_system_from_paths``.
    """
    raw_case, raw_system = extract_raw_case_system_from_paths(input_file, output_dir)
    override = _CASE_SYSTEM_OVERRIDE.get()
    if override is None:
        return raw_case, raw_system
    return (override[0] or raw_case, override[1] or raw_system)
