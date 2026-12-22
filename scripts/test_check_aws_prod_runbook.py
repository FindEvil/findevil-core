"""Tests for scripts/check_aws_prod_runbook.py (#671)."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check_aws_prod_runbook.py"


class AwsProdRunbookRefTests(unittest.TestCase):
    def test_runbook_refs_resolve(self) -> None:
        proc = subprocess.run(
            ["python3", str(CHECK)],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_checker_flags_missing_workflow(self) -> None:
        text = "Broken `.github/workflows/not-a-real-workflow.yml` reference.\n"
        path = ROOT / "docs" / "aws-prod" / "_test_bad_refs.md"
        try:
            path.write_text(text, encoding="utf-8")
            proc = subprocess.run(
                ["python3", str(CHECK), "--paths", str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("not-a-real-workflow.yml", proc.stderr)
        finally:
            if path.exists():
                path.unlink()


if __name__ == "__main__":
    unittest.main()