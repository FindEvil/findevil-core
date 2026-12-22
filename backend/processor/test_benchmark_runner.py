"""E2E scripted benchmark runner tests — no live model (#306)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import SimpleTestCase

from enterprise.benchmark.cost import estimate_cost_usd
from enterprise.benchmark.loader import default_scenarios_dir
from enterprise.benchmark.runner import run_benchmark


class BenchmarkCostTests(SimpleTestCase):
    def test_local_models_are_zero_cost(self):
        self.assertEqual(
            estimate_cost_usd(tokens_in=100_000, tokens_out=50_000, model="llama3.1"),
            0.0,
        )


class BenchmarkRunnerE2ETests(SimpleTestCase):
    def test_scripted_synthetic_fixture_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            result = run_benchmark(
                scenario_id="synthetic-runkey-persistence",
                scenarios_dir=default_scenarios_dir(),
                repeats=3,
                output_dir=out,
                scripted=True,
                scripted_mode="perfect",
                model="scripted-test",
            )
            self.assertEqual(len(result["results"]), 1)
            scenario_result = result["results"][0]
            self.assertTrue(scenario_result["defensible_every_time"])
            self.assertTrue(scenario_result["solved_every_time"])
            self.assertGreaterEqual(scenario_result["mean_score"], 95.0)
            self.assertTrue((out / "synthetic-runkey-persistence.json").is_file())
            self.assertTrue((out / "synthetic-runkey-persistence.md").is_file())
            self.assertTrue((out / "leaderboard.json").is_file())
            self.assertTrue((out / "leaderboard.md").is_file())
            payload = json.loads(
                (out / "synthetic-runkey-persistence.json").read_text(encoding="utf-8")
            )
            self.assertIn("time_to_first_correct_finding_seconds", payload["metrics"])
            self.assertEqual(payload["metrics"]["estimated_cost_usd"], 0.0)

    def test_manage_command_rejects_multiple_modes(self):
        with self.assertRaises(CommandError):
            call_command("run_benchmark", scripted=True, live=True)

    def test_manage_command_scripted(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            call_command(
                "run_benchmark",
                scenario="synthetic-clean-control",
                scenarios_dir=str(default_scenarios_dir()),
                scripted=True,
                scripted_mode="perfect",
                repeats=2,
                output_dir=str(out),
            )
            board = json.loads((out / "leaderboard.json").read_text(encoding="utf-8"))
            self.assertEqual(board["entries"][0]["scenario_id"], "synthetic-clean-control")
            self.assertTrue(board["entries"][0]["defensible_every_time"])
