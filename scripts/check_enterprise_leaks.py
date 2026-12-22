#!/usr/bin/env python3
"""Three-layer enterprise leak check for Find Evil Core (#688).

Modes:
  --static                           Layer 1: static Python/TS imports + Dockerfile stage guards
  --stripped-core                    Layer 2: copy backend without enterprise/, ruff + Django check/test
  --inspect-backend-core-image TAG   Layer 3a: verify built backend Core image has no enterprise/evidence
  --inspect-frontend-core-image TAG  Layer 3b: verify built frontend Core image has no enterprise files
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SHARED_BACKEND_DIRS = (
    "backend/processor",
    "backend/memory",
    "backend/services",
    "backend/file_processor",
)

FRONTEND_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
FRONTEND_SKIP_DIRS = {
    "node_modules",
    ".next",
    "enterprise",
    "dist",
    "build",
    "coverage",
}

# Match ES imports, dynamic imports, or CommonJS require targeting enterprise/ or @enterprise/.
_FRONTEND_ENTERPRISE_IMPORT_RE = re.compile(
    r"""(?:from\s+|import\s*\(?\s*|require\s*\(\s*)["'](?:[^"']*/)?@?enterprise(?:/[^"']*)?["']"""
)


def find_python_enterprise_imports(root: Path) -> list[str]:
    """AST-scan shared backend directories for any import of ``enterprise``."""
    offenders: list[str] = []
    for rel_dir in SHARED_BACKEND_DIRS:
        base = root / rel_dir
        if not base.is_dir():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            if py_file.name.startswith("test_"):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "enterprise" or alias.name.startswith(
                            "enterprise."
                        ):
                            rel = py_file.relative_to(root).as_posix()
                            offenders.append(
                                f"{rel}:{node.lineno}: import {alias.name}"
                            )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod == "enterprise" or mod.startswith("enterprise."):
                        rel = py_file.relative_to(root).as_posix()
                        offenders.append(f"{rel}:{node.lineno}: from {mod} import ...")
    return offenders


def find_frontend_enterprise_imports(frontend_root: Path) -> list[str]:
    """Scan non-enterprise frontend source files for imports from ``enterprise/``."""
    offenders: list[str] = []
    if not frontend_root.is_dir():
        return offenders
    for current_root, dirs, files in os.walk(frontend_root):
        dirs[:] = sorted(d for d in dirs if d not in FRONTEND_SKIP_DIRS)
        for name in sorted(files):
            path = Path(current_root) / name
            if path.suffix.lower() not in FRONTEND_EXTENSIONS:
                continue
            for lineno, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            ):
                stripped = line.lstrip()
                if stripped.startswith(("//", "*", "/*")):
                    continue
                if _FRONTEND_ENTERPRISE_IMPORT_RE.search(line):
                    rel = path.relative_to(frontend_root).as_posix()
                    offenders.append(f"{rel}:{lineno}: {stripped}")
    return offenders


def _extract_stage_body(dockerfile_text: str, stage_name: str) -> str | None:
    lines = dockerfile_text.splitlines()
    start_idx: int | None = None
    header_re = re.compile(
        rf"^\s*FROM\s+.+\s+AS\s+{re.escape(stage_name)}\s*$", re.IGNORECASE
    )
    any_from_re = re.compile(r"^\s*FROM\s+", re.IGNORECASE)
    for idx, line in enumerate(lines):
        if start_idx is None:
            if header_re.match(line):
                start_idx = idx + 1
        elif any_from_re.match(line):
            return "\n".join(lines[start_idx:idx])
    if start_idx is not None:
        return "\n".join(lines[start_idx:])
    return None


def _has_broad_backend_copy(text: str) -> bool:
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^COPY\s+backend/?\s+", stripped):
            return True
    return False


def check_dockerfiles(root: Path) -> list[str]:
    """Verify Core Docker build stages exclude enterprise folders."""
    errors: list[str] = []

    backend_df = root / "backend" / "Dockerfile"
    if not backend_df.is_file():
        errors.append("missing backend/Dockerfile")
    else:
        text = backend_df.read_text(encoding="utf-8")
        core_stage = _extract_stage_body(text, "core")
        ent_stage = _extract_stage_body(text, "enterprise")
        if core_stage is None:
            errors.append("backend/Dockerfile: missing 'AS core' stage")
        else:
            if _has_broad_backend_copy(core_stage):
                errors.append("backend/Dockerfile core stage must not COPY backend/")
            if "enterprise" in core_stage.lower():
                errors.append(
                    "backend/Dockerfile core stage must not reference enterprise"
                )
        if ent_stage is None:
            errors.append("backend/Dockerfile: missing 'AS enterprise' stage")

    for rel_df in (
        "backend/memory/Dockerfile",
        "backend/memory/Dockerfile.worker",
        "backend/services/sandbox_speakeasy/Dockerfile",
    ):
        df_path = root / rel_df
        if not df_path.is_file():
            errors.append(f"missing {rel_df}")
            continue
        text = df_path.read_text(encoding="utf-8")
        if _has_broad_backend_copy(text):
            errors.append(f"{rel_df} must not COPY backend/")
        if "enterprise" in text.lower():
            errors.append(f"{rel_df} must not reference enterprise")

    frontend_df = root / "frontend" / "findevilanalyzer" / "Dockerfile"
    if not frontend_df.is_file():
        errors.append("missing frontend/findevilanalyzer/Dockerfile")
    else:
        text = frontend_df.read_text(encoding="utf-8")
        builder_core = _extract_stage_body(text, "builder-core")
        core_runner = _extract_stage_body(text, "core")
        ent_runner = _extract_stage_body(text, "enterprise")
        if builder_core is None:
            errors.append(
                "frontend/findevilanalyzer/Dockerfile: missing 'AS builder-core'"
            )
        elif "rm -rf" not in builder_core or "enterprise" not in builder_core:
            errors.append(
                "frontend/findevilanalyzer/Dockerfile builder-core must delete enterprise trees"
            )
        if core_runner is None:
            errors.append("frontend/findevilanalyzer/Dockerfile: missing 'AS core'")
        if ent_runner is None:
            errors.append(
                "frontend/findevilanalyzer/Dockerfile: missing 'AS enterprise'"
            )

    return errors


def run_static_checks(root: Path) -> int:
    errors: list[str] = []
    py_hits = find_python_enterprise_imports(root)
    if py_hits:
        errors.append(
            "Python enterprise imports in shared backend:\n  " + "\n  ".join(py_hits)
        )

    fe_hits = find_frontend_enterprise_imports(root / "frontend" / "findevilanalyzer")
    if fe_hits:
        errors.append(
            "Frontend enterprise imports outside enterprise/:\n  "
            + "\n  ".join(fe_hits)
        )

    df_errors = check_dockerfiles(root)
    if df_errors:
        errors.append("Dockerfile separation errors:\n  " + "\n  ".join(df_errors))

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("static enterprise leak checks ok")
    return 0


def run_stripped_core_checks(root: Path) -> int:
    """Layer 2: physically delete backend/enterprise/ in a temp copy and verify Core works."""
    backend_src = root / "backend"
    if not backend_src.is_dir():
        print(f"missing backend directory: {backend_src}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="fe-stripped-core-") as tmp:
        tmp_backend = Path(tmp) / "backend"
        shutil.copytree(
            backend_src,
            tmp_backend,
            ignore=shutil.ignore_patterns(
                ".ruff_cache", "__pycache__", "db.sqlite3", "media"
            ),
        )
        enterprise_dir = tmp_backend / "enterprise"
        if enterprise_dir.exists():
            shutil.rmtree(enterprise_dir)
        assert not enterprise_dir.exists(), (
            "enterprise directory still exists after deletion"
        )

        env = os.environ.copy()
        env.pop("FE_EDITION", None)
        env["DJANGO_SETTINGS_MODULE"] = "file_processor.settings"
        env["DJANGO_USE_SQLITE_TESTS"] = "1"
        env["REDIS_HOST"] = env.get("REDIS_HOST", "127.0.0.1")

        test_env = env.copy()
        test_env["FE_EDITION"] = "core"
        commands: tuple[tuple[list[str], str, dict[str, str]], ...] = (
            (
                [sys.executable, "-m", "ruff", "check", "."],
                "ruff check (stripped Core)",
                env,
            ),
            (
                [sys.executable, "manage.py", "check"],
                "Django check (stripped Core)",
                env,
            ),
            (
                [
                    sys.executable,
                    "-c",
                    (
                        "import django; django.setup(); "
                        "from django.conf import settings; "
                        "from processor import edition; "
                        "assert 'enterprise' not in settings.INSTALLED_APPS, settings.INSTALLED_APPS; "
                        "assert edition.is_core_edition(), edition.get_edition()"
                    ),
                ],
                "verify enterprise excluded from INSTALLED_APPS and Core active",
                env,
            ),
            (
                [
                    sys.executable,
                    "manage.py",
                    "test",
                    "processor.test_edition",
                    "processor.test_first_run",
                    "processor.test_health",
                    "processor.test_seed_smoke_data",
                    "processor.test_sentry_privacy",
                ],
                "Core Django test suite (stripped Core)",
                test_env,
            ),
        )
        for cmd, label, cmd_env in commands:
            print(f"==> {label}")
            proc = subprocess.run(cmd, cwd=tmp_backend, env=cmd_env, check=False)
            if proc.returncode != 0:
                print(f"failed: {label}", file=sys.stderr)
                return proc.returncode
    print("stripped Core backend check ok")
    return 0


def inspect_backend_core_image(tag: str) -> int:
    """Layer 3a: prove built backend Core image excludes enterprise/evidence and boots as Core."""
    shell_check = (
        "set -eu; "
        "if [ -e /app/enterprise ]; then echo 'FAIL: /app/enterprise present' >&2; exit 1; fi; "
        "hits=$(find /app \\( -iname '*enterprise*' -o -iname 'test_ual.mdb' "
        "-o -iname 'LICENSE-ENTERPRISE' -o -iname 'glimmer.zip' \\)); "
        'if [ -n "$hits" ]; then printf "FAIL: unexpected files:\\n%s\\n" "$hits" >&2; exit 1; fi; '
        'DJANGO_SECRET_KEY=ci-inspect DJANGO_USE_SQLITE_TESTS=1 SKIP_DB_MIGRATE=1 python -c "'
        "import django; django.setup(); from processor import edition; "
        "assert edition.is_core_edition(), edition.get_edition(); "
        "assert edition.core_organization_limit() == 1; "
        "assert edition.core_teammate_limit() == 3; "
        "print('backend core image ok:', edition.get_edition().value)"
        '"'
    )
    proc = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "/bin/sh", tag, "-c", shell_check],
        check=False,
    )
    return proc.returncode


def inspect_frontend_core_image(tag: str) -> int:
    """Layer 3b: prove built frontend Core image excludes enterprise artifacts."""
    shell_check = (
        "set -eu; "
        "if [ -e /app/enterprise ]; then echo 'FAIL: /app/enterprise present' >&2; exit 1; fi; "
        "hits=$(find /app -path /app/node_modules -prune -o "
        "\\( -iname '*enterprise*' -o -iname 'LICENSE-ENTERPRISE' \\) -print); "
        'if [ -n "$hits" ]; then printf "FAIL: unexpected files:\\n%s\\n" "$hits" >&2; exit 1; fi; '
        "echo 'frontend core image ok'"
    )
    proc = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "/bin/sh", tag, "-c", shell_check],
        check=False,
    )
    return proc.returncode


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--static", action="store_true", help="Run Layer 1 static leak checks"
    )
    group.add_argument(
        "--stripped-core",
        action="store_true",
        help="Run Layer 2 physical deletion checks on a temporary Core backend copy",
    )
    group.add_argument(
        "--inspect-backend-core-image",
        metavar="TAG",
        help="Run Layer 3a inspection on a built backend Core image",
    )
    group.add_argument(
        "--inspect-frontend-core-image",
        metavar="TAG",
        help="Run Layer 3b inspection on a built frontend Core image",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.static:
        return run_static_checks(REPO_ROOT)
    if args.stripped_core:
        return run_stripped_core_checks(REPO_ROOT)
    if args.inspect_backend_core_image:
        return inspect_backend_core_image(args.inspect_backend_core_image)
    if args.inspect_frontend_core_image:
        return inspect_frontend_core_image(args.inspect_frontend_core_image)
    return 2


if __name__ == "__main__":
    sys.exit(main())
