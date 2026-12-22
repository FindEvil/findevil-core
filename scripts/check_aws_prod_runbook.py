#!/usr/bin/env python3
"""Verify docs/aws-prod runbook references exist in the repo (#671 AC-5)."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AWS_PROD_DOCS = REPO_ROOT / "docs" / "aws-prod"
RUNBOOK_FILES = ("RUNBOOK.md", "owner-checklist.md")
MGMT_CMD_DIR = REPO_ROOT / "backend" / "processor" / "management" / "commands"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"

WORKFLOW_PATH_RE = re.compile(r"\.github/workflows/([\w-]+\.yml)")
WORKFLOW_BACKTICK_RE = re.compile(r"`([\w-]+\.yml)`")
SCRIPT_PATH_RE = re.compile(r"`(scripts/[\w./-]+)`")
INFRA_PATH_RE = re.compile(r"`(infra/[\w./-]+)`")
MANAGE_PY_RE = re.compile(r"manage\.py\s+([\w_]+)")
MD_LINK_RE = re.compile(r"\]\(([^)#]+)\)")


def _read_doc_paths() -> list[Path]:
    paths = []
    for name in RUNBOOK_FILES:
        path = AWS_PROD_DOCS / name
        if not path.is_file():
            raise FileNotFoundError(f"missing required doc: {path}")
        paths.append(path)
    return paths


def _resolve_doc_link(source: Path, target: str) -> Path:
    target = target.strip()
    if target.startswith("/"):
        return REPO_ROOT / target.lstrip("/")
    return (source.parent / target).resolve()


def _management_command_exists(cmd: str) -> bool:
    return (MGMT_CMD_DIR / f"{cmd}.py").is_file()


def collect_errors(text: str, source: Path) -> list[str]:
    errors: list[str] = []

    known_workflows = {p.name for p in WORKFLOWS_DIR.glob("*.yml")}

    for match in WORKFLOW_PATH_RE.finditer(text):
        wf = match.group(1)
        path = WORKFLOWS_DIR / wf
        if not path.is_file():
            errors.append(f"{source}: workflow not found: .github/workflows/{wf}")

    for match in WORKFLOW_BACKTICK_RE.finditer(text):
        wf = match.group(1)
        if wf not in known_workflows:
            continue
        if not (WORKFLOWS_DIR / wf).is_file():
            errors.append(f"{source}: workflow not found: {wf}")

    for match in SCRIPT_PATH_RE.finditer(text):
        rel = match.group(1)
        path = REPO_ROOT / rel
        if not path.is_file():
            errors.append(f"{source}: script not found: {rel}")

    for match in INFRA_PATH_RE.finditer(text):
        rel = match.group(1)
        path = REPO_ROOT / rel
        if not path.is_file():
            errors.append(f"{source}: infra path not found: {rel}")

    for match in MANAGE_PY_RE.finditer(text):
        cmd = match.group(1)
        if not _management_command_exists(cmd):
            errors.append(f"{source}: management command not found: {cmd}")

    for match in MD_LINK_RE.finditer(text):
        href = match.group(1).strip()
        if href.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = _resolve_doc_link(source, href)
        try:
            resolved.relative_to(REPO_ROOT)
        except ValueError:
            errors.append(f"{source}: link escapes repo: {href}")
            continue
        if not resolved.is_file():
            errors.append(f"{source}: broken doc link: {href} (expected {resolved})")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--paths",
        nargs="*",
        type=Path,
        default=None,
        help="Optional extra markdown files to scan",
    )
    args = parser.parse_args(argv)

    sources = _read_doc_paths()
    if args.paths:
        sources.extend(args.paths)

    all_errors: list[str] = []
    for path in sources:
        text = path.read_text(encoding="utf-8")
        all_errors.extend(collect_errors(text, path))

    if all_errors:
        for line in sorted(set(all_errors)):
            print(line, file=sys.stderr)
        return 1

    print(f"OK: {len(sources)} runbook file(s), all references resolve.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())