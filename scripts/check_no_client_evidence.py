#!/usr/bin/env python3
"""Fail if git tracks client forensic evidence or oversized blobs.

Safety block for Find Evil Core / Forensics split (umbrella #678): make it
impossible to commit engagement evidence by accident.

Checks every path from ``git ls-files`` (or paths passed on the CLI):

1. Basename ``Glimmer.zip`` is always banned (never allowlisted).
2. Evidence-shaped extensions / ``$MFT`` / ``MFT`` basenames outside an
   allowlisted fixtures / testdata / samples / fuzz-corpus tree → fail.
3. Any tracked file larger than 20 MiB → fail.

Does not open or print file contents — paths and sizes only.

Note: ``backend/processor/parsers/UAL/test_ual.mdb`` exists only in git
history (removed in an earlier cleanup). This gate keeps new ``*.mdb``
out of the tree; we do not rewrite history.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Hard cap on any tracked blob (binary or otherwise).
MAX_BYTES = 20 * 1024 * 1024

# Always banned — client archive name, any directory.
ALWAYS_BANNED = re.compile(r"(?i)(^|/)Glimmer\.zip$")

# Evidence-shaped paths (matched against the full repo-relative path).
EVIDENCE_PATH = re.compile(
    r"(?i)"
    r"("
    r"\.(?:e01|ex01|l01|ad1|aff4?|raw|dd|vmem|mem|vhd|vhdx|vmdk|qcow2|vdi|"
    r"img|dmg|wim|dmp|evtx|mdb|mft)$"
    r"|(^|/)\$?MFT$"
    r")"
)

# Trees where tiny synthetic / public samples are allowed (not Glimmer.zip).
ALLOWLIST_DIR = re.compile(
    r"(?i)^("
    r"tests/fixtures/"
    r"|frontend/findevilanalyzer/e2e/fixtures/"
    r"|fixtures/"
    r"|backend/processor/testdata/"
    r"|backend/.+/testdata/"
    r"|backend/.+/samples/"
    r"|experiments/.+/tests/fixtures/"
    r"|experiments/.+/fuzz/corpus/"
    r")"
)


def _git_ls_files(repo: Path) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo), "ls-files", "-z"],
        stderr=subprocess.DEVNULL,
    )
    if not out:
        return []
    return [p for p in out.decode("utf-8", errors="surrogateescape").split("\0") if p]


def is_allowlisted(path: str) -> bool:
    """Return True when path sits under an approved fixtures-style tree."""
    norm = path.replace("\\", "/")
    return bool(ALLOWLIST_DIR.match(norm))


def classify_path(path: str) -> str | None:
    """Return a short reason string if ``path`` is banned, else None."""
    norm = path.replace("\\", "/")
    if ALWAYS_BANNED.search(norm):
        return "banned archive name (Glimmer.zip)"
    if EVIDENCE_PATH.search(norm) and not is_allowlisted(norm):
        return "evidence-shaped path outside allowlisted fixtures"
    return None


def check_paths(
    paths: list[str],
    *,
    repo: Path,
    max_bytes: int = MAX_BYTES,
) -> list[str]:
    """Return human-readable violation lines (empty means clean)."""
    violations: list[str] = []
    for rel in paths:
        reason = classify_path(rel)
        if reason:
            violations.append(f"{rel}: {reason}")
            continue
        full = repo / rel
        try:
            size = full.stat().st_size
        except OSError:
            # Missing working-tree file (sparse checkout / submodule edge):
            # still flag path-pattern hits above; skip size.
            continue
        if size > max_bytes:
            violations.append(f"{rel}: tracked file is {size} bytes (limit {max_bytes})")
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional paths to check (default: all git-tracked files)",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=REPO_ROOT,
        help="Repository root (default: parent of scripts/)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=MAX_BYTES,
        help=f"Maximum tracked file size in bytes (default: {MAX_BYTES})",
    )
    args = parser.parse_args(argv)

    repo = args.repo.resolve()
    paths = list(args.paths) if args.paths else _git_ls_files(repo)
    violations = check_paths(paths, repo=repo, max_bytes=args.max_bytes)
    if violations:
        print("error: client evidence / oversized blob gate failed:", file=sys.stderr)
        for line in violations:
            print(f"  {line}", file=sys.stderr)
        print(
            "Remove the file from the index (do not commit evidence). "
            "Synthetic fixtures belong under allowlisted fixture dirs only.",
            file=sys.stderr,
        )
        return 1
    print(f"ok: checked {len(paths)} path(s); no evidence-shaped or >20MiB tracked files")
    return 0


if __name__ == "__main__":
    # Avoid surprises when run under pre-commit with a custom cwd.
    os.chdir(REPO_ROOT)
    sys.exit(main())
