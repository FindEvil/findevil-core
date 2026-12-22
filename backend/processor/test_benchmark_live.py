"""HM-0 live harness benchmark tests (mocked triage; no live model)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import TestCase, override_settings

from enterprise.benchmark.loader import load_scenario
from enterprise.benchmark.runner import run_benchmark
from enterprise.investigation_ai.benchmark_live import (
    HARNESS_ORG_FOLDER_PREFIX,
    HarnessSafetyError,
    _bulk_actions_for_org,
    _parse_bulk_pairs,
    create_isolated_harness_org,
    is_harness_isolated_org,
    teardown_isolated_harness_org,
    tenant_scoped_es_document_id,
)
from processor.models import Organization


class HarnessOrgSafetyTests(TestCase):
    def test_harness_org_prefix(self):
        org = create_isolated_harness_org(scenario_id="synthetic-clean-control")
        self.assertTrue(is_harness_isolated_org(org))
        self.assertTrue(org.folder_path.startswith(HARNESS_ORG_FOLDER_PREFIX))
        teardown_isolated_harness_org(org)
        self.assertFalse(Organization.objects.filter(id=org.id).exists())

    def test_teardown_refuses_production_org(self):
        org = Organization.objects.create(name="Org Contoso", folder_path="contoso")
        with self.assertRaises(HarnessSafetyError):
            teardown_isolated_harness_org(org)


class EvidenceBulkParseTests(TestCase):
    _FIXTURE_BULK = "\n".join(
        [
            '{"index":{"_index":"evtx","_id":"doc-7045"}}',
            '{"hostname":"WS-01","search_blob":"svc install"}',
        ]
    )

    def test_bulk_actions_stamp_case_name(self):
        pairs = _parse_bulk_pairs(self._FIXTURE_BULK)
        actions = _bulk_actions_for_org(pairs, case_name="harness_bench_x", system_name="WS-01")
        self.assertEqual(actions[0]["_index"], "evtx")
        self.assertEqual(actions[0]["_source"]["case_name"], "harness_bench_x")
        self.assertEqual(actions[0]["_source"]["system_name"], "WS-01")
        self.assertNotEqual(actions[0]["_id"], "doc-7045")
        self.assertTrue(str(actions[0]["_id"]).startswith("hb_"))
        self.assertEqual(actions[0]["_source"]["benchmark_fixture_document_id"], "doc-7045")

    def test_scoped_document_ids_differ_across_tenants_same_fixture_id(self):
        pairs = _parse_bulk_pairs(self._FIXTURE_BULK)
        tenant_a = "harness_bench_aaa111"
        tenant_b = "harness_bench_bbb222"
        actions_a = _bulk_actions_for_org(pairs, case_name=tenant_a, system_name="WS-01")
        actions_b = _bulk_actions_for_org(pairs, case_name=tenant_b, system_name="WS-01")
        self.assertNotEqual(actions_a[0]["_id"], actions_b[0]["_id"])
        self.assertEqual(
            actions_a[0]["_id"],
            tenant_scoped_es_document_id(
                case_name=tenant_a,
                index_name="evtx",
                source_document_id="doc-7045",
            ),
        )
        # Idempotent re-ingest for the same tenant reuses the same scoped _id.
        actions_a_retry = _bulk_actions_for_org(pairs, case_name=tenant_a, system_name="WS-01")
        self.assertEqual(actions_a[0]["_id"], actions_a_retry[0]["_id"])


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True, INVESTIGATION_AI_API_KEY="test-key")
class LiveBenchmarkRunnerTests(TestCase):
    @patch(
        "enterprise.investigation_ai.benchmark_live.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch("enterprise.investigation_assistant.triage_orchestrator.run_triage_job")
    @patch("enterprise.investigation_ai.benchmark_live.ingest_scenario_evidence")
    def test_run_benchmark_live_cycles_org(self, mock_ingest, mock_triage, _probe):
        mock_ingest.return_value = {"indexed": 1, "systems": ["WS-01"]}
        mock_triage.return_value = "completed"

        scenario_path = (
            Path(__file__).resolve().parents[2]
            / "fixtures"
            / "benchmark"
            / "scenarios"
            / "synthetic-runkey-persistence"
            / "scenario.yaml"
        )
        scenario = load_scenario(scenario_path)

        def _fake_triage(job_id, org_id):
            from processor.models import InvestigationTriageJob

            job = InvestigationTriageJob.objects.get(id=job_id)
            job.status = job.STATUS_COMPLETED
            job.report = {
                "job_id": job_id,
                "organization_id": org_id,
                "summary": "harness",
                "top_findings": [],
                "suggested_pivots": [],
                "coverage_gaps": [],
                "citations": [],
                "proposed_lead_ids": [],
                "stop_reason": "completed",
                "budget_usage": {
                    "steps_used": 1,
                    "wall_clock_seconds": 1,
                    "tokens_in": 0,
                    "tokens_out": 0,
                },
            }
            job.save(update_fields=["status", "report", "updated_at"])
            return job.STATUS_COMPLETED

        mock_triage.side_effect = _fake_triage

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with patch("enterprise.benchmark.runner.load_scenario", return_value=scenario):
                with patch(
                    "enterprise.benchmark.runner.resolve_scenario_paths",
                    return_value=[scenario_path],
                ):
                    result = run_benchmark(
                        scenario_id="synthetic-runkey-persistence",
                        repeats=2,
                        output_dir=out,
                        live=True,
                    )

            self.assertEqual(len(result["results"]), 1)
            repeat = result["results"][0]["repeat_summary"]
            self.assertEqual(repeat["repeats"], 2)
            self.assertIn("score_spread", repeat)
            harness_orgs = Organization.objects.filter(
                folder_path__startswith=HARNESS_ORG_FOLDER_PREFIX
            )
            self.assertEqual(harness_orgs.count(), 0)
            self.assertEqual(mock_triage.call_count, 2)
            payload = json.loads(
                (out / "synthetic-runkey-persistence.json").read_text(encoding="utf-8")
            )
            self.assertIn("role_models", payload)
