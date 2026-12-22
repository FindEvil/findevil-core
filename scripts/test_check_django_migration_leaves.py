"""Tests for scripts/check_django_migration_leaves.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
_CHECK_PATH = SCRIPTS / "check_django_migration_leaves.py"
_spec = importlib.util.spec_from_file_location(
    "check_django_migration_leaves", _CHECK_PATH
)
assert _spec and _spec.loader
_check = importlib.util.module_from_spec(_spec)
sys.modules["check_django_migration_leaves"] = _check
_spec.loader.exec_module(_check)
find_leaf_collisions = _check.find_leaf_collisions
migration_leaf_files = _check.migration_leaf_files

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check_django_migration_leaves.py"


def _write_migration(
    migrations_dir: Path, stem: str, dependencies: list[tuple[str, str]]
) -> None:
    lines = [
        "from django.db import migrations",
        "",
        "",
        "class Migration(migrations.Migration):",
        "    dependencies = [",
    ]
    for app, name in dependencies:
        lines.append(f'        ("{app}", "{name}"),')
    lines.extend(
        [
            "    ]",
            "    operations = []",
            "",
        ]
    )
    (migrations_dir / f"{stem}.py").write_text("\n".join(lines), encoding="utf-8")


class MigrationLeafGraphTests(unittest.TestCase):
    def test_linear_history_single_leaf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            migrations = base / "demoapp" / "migrations"
            migrations.mkdir(parents=True)
            (migrations / "__init__.py").touch()
            _write_migration(migrations, "0001_initial", [])
            _write_migration(migrations, "0002_followup", [("demoapp", "0001_initial")])

            leaves = migration_leaf_files("demoapp", migrations)
            self.assertEqual([p.name for p in leaves], ["0002_followup.py"])

            errors = find_leaf_collisions(base)
            self.assertEqual(errors, [])

    def test_parallel_branches_report_two_leaves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            migrations = base / "demoapp" / "migrations"
            migrations.mkdir(parents=True)
            (migrations / "__init__.py").touch()
            _write_migration(migrations, "0001_initial", [])
            _write_migration(migrations, "0002_branch_a", [("demoapp", "0001_initial")])
            _write_migration(migrations, "0002_branch_b", [("demoapp", "0001_initial")])

            leaves = migration_leaf_files("demoapp", migrations)
            self.assertEqual(len(leaves), 2)

            errors = find_leaf_collisions(base)
            self.assertEqual(len(errors), 1)
            self.assertIn("0002_branch_a.py", errors[0])
            self.assertIn("0002_branch_b.py", errors[0])

    def test_repo_processor_graph_has_single_leaf(self) -> None:
        proc = subprocess.run(
            ["python3", str(CHECK)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
