"""Tests for check_compose_prod_sso_env.py (#659)."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check_compose_prod_sso_env.py"


class ComposeProdSsoEnvCheckTests(unittest.TestCase):
    def test_check_passes_on_repo_compose(self) -> None:
        proc = subprocess.run(
            ["python3", str(CHECK)],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()