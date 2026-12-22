#!/usr/bin/env python3
"""Fail when any Django app has more than one migration leaf (parallel endpoints).

Parallel leaves usually mean two branches each added the same migration number
before a merge migration landed. CI should catch that before merge to main.

Usage (from repo root):
  python3 scripts/check_django_migration_leaves.py [--backend PATH]

Exit codes:
  0 — each app has at most one leaf
  1 — one or more apps have colliding leaves
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BACKEND = REPO_ROOT / "backend"


def _str_constant(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def parse_migration_dependencies(path: Path) -> list[tuple[str, str]]:
    """Return (app_label, migration_name) pairs from a migration module."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    deps: list[tuple[str, str]] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef) or node.name != "Migration":
            continue
        for stmt in node.body:
            if not isinstance(stmt, ast.Assign):
                continue
            for target in stmt.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == "dependencies"
                    and isinstance(stmt.value, ast.List)
                ):
                    for elt in stmt.value.elts:
                        if isinstance(elt, ast.Tuple) and len(elt.elts) >= 2:
                            app = _str_constant(elt.elts[0])
                            name = _str_constant(elt.elts[1])
                            if app and name:
                                deps.append((app, name))
    return deps


def migration_leaf_files(app_label: str, migrations_dir: Path) -> list[Path]:
    """Migration files in this app that are not dependencies of another migration."""
    files = sorted(
        p
        for p in migrations_dir.glob("*.py")
        if p.name != "__init__.py" and not p.name.startswith(".")
    )
    if not files:
        return []

    referenced_in_app: set[str] = set()
    for path in files:
        for dep_app, dep_name in parse_migration_dependencies(path):
            if dep_app == app_label:
                referenced_in_app.add(dep_name)

    leaves = [p for p in files if p.stem not in referenced_in_app]
    return sorted(leaves, key=lambda p: p.name)


def find_leaf_collisions(backend_root: Path) -> list[str]:
    errors: list[str] = []
    for migrations_dir in sorted(backend_root.glob("*/migrations")):
        if not migrations_dir.is_dir():
            continue
        app_label = migrations_dir.parent.name
        leaves = migration_leaf_files(app_label, migrations_dir)
        if len(leaves) <= 1:
            continue
        rel_paths: list[str] = []
        for p in leaves:
            try:
                rel_paths.append(str(p.relative_to(REPO_ROOT)))
            except ValueError:
                rel_paths.append(str(p))
        joined = ", ".join(rel_paths)
        errors.append(
            f"Django app {app_label!r} has {len(leaves)} migration leaves "
            f"(expected at most one): {joined}"
        )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--backend",
        type=Path,
        default=DEFAULT_BACKEND,
        help="Path to Django backend root (default: backend/)",
    )
    args = parser.parse_args(argv)
    backend = args.backend.resolve()
    if not backend.is_dir():
        print(f"error: backend path not found: {backend}", file=sys.stderr)
        return 1

    errors = find_leaf_collisions(backend)
    if not errors:
        return 0

    for line in errors:
        print(line, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
