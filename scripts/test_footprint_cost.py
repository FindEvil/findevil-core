"""Footprint cost estimates vs #659 plan targets."""

from __future__ import annotations

import unittest

from infra.footprint_cost import estimate_footprint, load_prices


class FootprintCostTests(unittest.TestCase):
    def test_running_near_plan_target(self) -> None:
        prices = load_prices()
        running = estimate_footprint(prices, nat_enabled=True, instances_running=True)
        self.assertGreaterEqual(running["total"], 430)
        self.assertLessEqual(running["total"], 450)

    def test_parked_with_nat_near_plan(self) -> None:
        prices = load_prices()
        parked = estimate_footprint(prices, nat_enabled=True, instances_running=False)
        self.assertGreaterEqual(parked["total"], 140)
        self.assertLessEqual(parked["total"], 170)

    def test_parked_without_nat_near_plan(self) -> None:
        prices = load_prices()
        parked = estimate_footprint(prices, nat_enabled=False, instances_running=False)
        self.assertGreaterEqual(parked["total"], 105)
        self.assertLessEqual(parked["total"], 140)


if __name__ == "__main__":
    unittest.main()