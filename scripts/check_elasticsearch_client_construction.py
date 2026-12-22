#!/usr/bin/env python3
"""Fail CI if Elasticsearch( is constructed outside the shared client factory (#665 AC-3)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"

ALLOWED_FILES = {
    BACKEND / "processor" / "elasticsearch_client.py",
}

_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".next"}
_PATTERN = re.compile(r"(?<![\w.])Elasticsearch\(")


def _scan_file(path: Path) -> list[tuple[int, str]]:
    rel = path.resolve()
    if rel in ALLOWED_FILES:
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if "DryElasticsearch(" in line:
            continue
        if _PATTERN.search(line):
            hits.append((line_no, line.strip()))
    return hits


def main() -> int:
    violations: list[str] = []
    for path in sorted(BACKEND.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        for line_no, snippet in _scan_file(path):
            rel = path.relative_to(ROOT)
            violations.append(f"{rel}:{line_no}: {snippet}")

    if violations:
        print(
            "elasticsearch-client-guard: direct Elasticsearch() construction found "
            "(use processor.elasticsearch_client):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  {v}", file=sys.stderr)
        return 1
    print("elasticsearch-client-guard: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())