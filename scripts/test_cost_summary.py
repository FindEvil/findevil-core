"""Unit tests for scripts/infra/cost_summary.py (#663)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from infra.cost_summary import load_prices, summarize_plan

FIXTURES = Path(__file__).resolve().parent / "infra" / "fixtures"
PRICES = Path(__file__).resolve().parents[1] / "infra" / "pricing" / "prices.json"


class CostSummaryTests(unittest.TestCase):
    def test_add_instance_is_priced(self) -> None:
        plan = json.loads(
            (FIXTURES / "plan_add_instance.json").read_text(encoding="utf-8")
        )
        prices = load_prices(PRICES)
        summary = summarize_plan(plan, prices, credits_monthly=500)
        self.assertGreater(summary["monthly_delta"], 100)
        self.assertIn("m7g.xlarge", prices["resources"]["aws_instance"])
        self.assertIn("Estimated monthly cost change", summary["markdown"])

    def test_replace_shows_data_banner(self) -> None:
        plan = json.loads(
            (FIXTURES / "plan_ebs_volume_replace.json").read_text(encoding="utf-8")
        )
        prices = load_prices(PRICES)
        summary = summarize_plan(plan, prices)
        self.assertIn("DATA IMPACT", summary["markdown"])


if __name__ == "__main__":
    unittest.main()