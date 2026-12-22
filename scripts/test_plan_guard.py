"""Unit tests for scripts/infra/plan_guard.py (#663)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from infra.plan_guard import (
    DESTROY_OVERRIDE_LABEL,
    evaluate_plan,
    find_data_resource_violations,
)

FIXTURES = Path(__file__).resolve().parent / "infra" / "fixtures"


class PlanGuardTests(unittest.TestCase):
    def test_ebs_volume_replace_blocked(self) -> None:
        plan = json.loads(
            (FIXTURES / "plan_ebs_volume_replace.json").read_text(encoding="utf-8")
        )
        findings = find_data_resource_violations(plan)
        self.assertEqual(len(findings), 1)
        self.assertIn("aws_ebs_volume.data", findings[0].address)

        blocked, _warnings = evaluate_plan(plan, pr_labels=[])
        self.assertEqual(len(blocked), 1)

    def test_override_label_allows_destroy(self) -> None:
        plan = json.loads(
            (FIXTURES / "plan_ebs_volume_replace.json").read_text(encoding="utf-8")
        )
        blocked, _ = evaluate_plan(plan, pr_labels=[DESTROY_OVERRIDE_LABEL])
        self.assertEqual(blocked, [])

    def test_sensitive_marker_in_plan_text(self) -> None:
        plan = {"resource_changes": []}
        text = '  + db_password = "supersecretvalue123"\n'
        _blocked, warnings = evaluate_plan(plan, plan_text=text)
        self.assertTrue(any("secret" in w.lower() for w in warnings))


if __name__ == "__main__":
    unittest.main()