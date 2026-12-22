"""Unit tests for the three-layer enterprise leak checker (#688)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from check_enterprise_leaks import (
    REPO_ROOT,
    check_dockerfiles,
    find_frontend_enterprise_imports,
    find_python_enterprise_imports,
    run_static_checks,
)


class EnterpriseLeakCheckTests(unittest.TestCase):
    def test_repo_passes_static_checks(self) -> None:
        self.assertEqual(run_static_checks(REPO_ROOT), 0)

    def test_catches_python_enterprise_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "backend" / "processor" / "bad.py"
            target.parent.mkdir(parents=True)
            target.write_text(
                "import enterprise\nfrom enterprise.apps import EnterpriseConfig\n"
            )
            hits = find_python_enterprise_imports(root)
            self.assertEqual(len(hits), 2)
            self.assertIn("backend/processor/bad.py:1", hits[0])
            self.assertIn("backend/processor/bad.py:2", hits[1])

    def test_catches_frontend_enterprise_imports_outside_enterprise_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fe_root = Path(tmp) / "frontend"
            (fe_root / "components").mkdir(parents=True)
            (fe_root / "enterprise").mkdir(parents=True)
            (fe_root / "components" / "Bad.tsx").write_text(
                'import x from "@/enterprise/billing";\n'
                'const y = require("../enterprise/sso");\n'
            )
            # Files inside enterprise/ itself are allowed to reference enterprise modules.
            (fe_root / "enterprise" / "Ok.tsx").write_text(
                'import ok from "@/enterprise/internal";\n'
            )
            hits = find_frontend_enterprise_imports(fe_root)
            self.assertEqual(len(hits), 2)
            self.assertTrue(all(h.startswith("components/Bad.tsx:") for h in hits))

    def test_rejects_broad_backend_copy_in_core_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "backend" / "memory").mkdir(parents=True)
            (root / "backend" / "services" / "sandbox_speakeasy").mkdir(parents=True)
            (root / "frontend" / "findevilanalyzer").mkdir(parents=True)

            (root / "backend" / "Dockerfile").write_text(
                "FROM python:3.12 AS core\nCOPY backend/ /app/\n"
                "FROM core AS enterprise\nCOPY backend/enterprise/ /app/enterprise/\n"
            )
            (root / "backend" / "memory" / "Dockerfile").write_text(
                "FROM python:3.12\n"
            )
            (root / "backend" / "memory" / "Dockerfile.worker").write_text(
                "FROM python:3.12\n"
            )
            (
                root / "backend" / "services" / "sandbox_speakeasy" / "Dockerfile"
            ).write_text("FROM python:3.11\n")
            (root / "frontend" / "findevilanalyzer" / "Dockerfile").write_text(
                "FROM node:20 AS builder-core\nRUN rm -rf enterprise\n"
                "FROM node:20 AS core\nFROM node:20 AS enterprise\n"
            )

            errors = check_dockerfiles(root)
            self.assertTrue(any("must not COPY backend/" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
