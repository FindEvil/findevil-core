"""HM-1a: hit_rankings FP verdict parsing and shadow telemetry (no lead suppression)."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.baseline_evidence_hunt import (
    build_hit_ranking_shadow_telemetry,
    package_durable_baseline_signals,
)
from enterprise.investigation_assistant.tools.executors import ToolContext
from enterprise.investigation_assistant.triage_orchestrator import _accepted_hit_rankings
from processor.models import InvestigationLead, InvestigationTriageJob, Organization
from processor.test_tenant_permissions import make_tenant
from processor.test_triage_synthetic_eval import _hit, _search


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    INVESTIGATION_AI_MOCK_TOOLS=True,
)
class HitRankingVerdictParsingTests(TestCase):
    def test_valid_verdicts_and_allowlist(self):
        content = (
            '{"rankings":['
            '{"doc_id":"doc-a","verdict":"benign","reason":"vendor path","pivot_hint":null},'
            '{"doc_id":"doc-b","verdict":"suspicious","reason":"odd service","pivot_hint":"who installed?"},'
            '{"doc_id":"doc-c","verdict":"malicious","reason":"ransom note filename"},'
            '{"doc_id":"doc-invented","verdict":"malicious","reason":"should drop"}'
            "]}"
        )
        accepted = _accepted_hit_rankings(content, {"doc-a", "doc-b", "doc-c"})
        self.assertEqual(len(accepted), 3)
        by_id = {row["doc_id"]: row for row in accepted}
        self.assertEqual(by_id["doc-a"]["verdict"], "benign")
        self.assertIsNone(by_id["doc-a"]["pivot_hint"])
        self.assertEqual(by_id["doc-b"]["verdict"], "suspicious")
        self.assertEqual(by_id["doc-b"]["pivot_hint"], "who installed?")
        self.assertEqual(by_id["doc-c"]["verdict"], "malicious")

    def test_invalid_verdict_recorded_as_no_verdict(self):
        accepted = _accepted_hit_rankings(
            '{"rankings":[{"doc_id":"doc-a","verdict":"definitely-evil","reason":"x"}]}',
            {"doc-a"},
        )
        self.assertEqual(accepted[0]["verdict"], "no_verdict")
        self.assertTrue(accepted[0].get("invalid_verdict"))

    def test_legacy_lead_boolean_maps_to_verdict(self):
        accepted = _accepted_hit_rankings(
            '{"rankings":[{"doc_id":"doc-a","lead":false,"reason":"noise"}]}',
            {"doc-a"},
        )
        self.assertEqual(accepted[0]["verdict"], "benign")
        accepted2 = _accepted_hit_rankings(
            '{"rankings":[{"doc_id":"doc-b","lead":true,"reason":"keep"}]}',
            {"doc-b"},
        )
        self.assertEqual(accepted2[0]["verdict"], "suspicious")

    def test_malformed_json_returns_empty(self):
        self.assertEqual(_accepted_hit_rankings("not json", {"doc-a"}), [])


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_TRIAGE_UNLIMITED=False,
    INVESTIGATION_AI_MOCK_TOOLS=True,
)
class HitRankingShadowTelemetryTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("verdict_user", self.org)
        self.job = InvestigationTriageJob.objects.create(
            id="job_verdict_shadow",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="idem-verdict-shadow",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            cases_enabled=True,
            triage_job_id=self.job.id,
            max_propose_lead_per_job=10,
        )
        self.summaries = [
            _search(
                "call_7045",
                {
                    "indices": ["evtx"],
                    "query": {"match_phrase": {"search_blob": "7045"}},
                    "baseline_esql_family": "persistence_services",
                },
                [
                    _hit(
                        doc_id="doc-7045-ws01",
                        index="evtx",
                        host="WS-01",
                        event_code="7045",
                        blob="unusual service BinaryPath in staging path on WS-01",
                    )
                ],
            )
        ]

    def _package_with_rankings(self, rankings: list[dict]) -> list[str]:
        proposed: list[str] = []
        package_durable_baseline_signals(
            ctx=self.ctx,
            tool_summaries=self.summaries,
            proposed_lead_ids=proposed,
        )
        shadow = build_hit_ranking_shadow_telemetry(
            tool_summaries=self.summaries,
            hit_rankings=rankings,
            organization_id=self.org.id,
            proposed_lead_ids=proposed,
        )
        return proposed, shadow

    def test_shadow_records_would_drop_benign_with_lead_still_created(self):
        rankings = [
            {
                "doc_id": "doc-7045-ws01",
                "verdict": "benign",
                "reason": "false positive",
                "pivot_hint": None,
            }
        ]
        proposed, shadow = self._package_with_rankings(rankings)
        self.assertEqual(len(proposed), 1)
        cand = shadow["per_candidate"][0]
        self.assertTrue(cand["would_drop_benign"])
        self.assertTrue(cand["lead_created"])
        self.assertEqual(shadow["would_drop_benign_total"], 1)
        fam = shadow["per_family"]["persistence_services"]
        self.assertEqual(fam["would_drop_benign"], 1)
        self.assertEqual(fam["leads_eventual"], 1)

    def test_identical_leads_regardless_of_ranking_verdict(self):
        rankings_benign = [
            {"doc_id": "doc-7045-ws01", "verdict": "benign", "reason": "x", "pivot_hint": None}
        ]
        rankings_malicious = [
            {
                "doc_id": "doc-7045-ws01",
                "verdict": "malicious",
                "reason": "y",
                "pivot_hint": "pivot",
            }
        ]
        rankings_invalid = [
            {
                "doc_id": "doc-7045-ws01",
                "verdict": "no_verdict",
                "reason": "z",
                "invalid_verdict": True,
            }
        ]
        lead_sets = []
        for rankings in (rankings_benign, rankings_malicious, rankings_invalid):
            InvestigationLead.objects.filter(organization=self.org).delete()
            proposed, _shadow = self._package_with_rankings(rankings)
            leads = list(InvestigationLead.objects.filter(id__in=proposed))
            lead_sets.append(
                {
                    "count": len(leads),
                    "titles": [lead.title for lead in leads],
                    "citations": sorted(
                        {c.get("id") for lead in leads for c in (lead.citations or []) if c}
                    ),
                }
            )
        self.assertEqual(lead_sets[0], lead_sets[1])
        self.assertEqual(lead_sets[1], lead_sets[2])


class HitRankingScorecardMarkdownTests(TestCase):
    def test_scorecard_includes_shadow_section(self):
        from enterprise.benchmark.reporting import render_scorecard_markdown

        md = render_scorecard_markdown(
            {
                "scenario_id": "synthetic-runkey",
                "model": "test",
                "repeat_summary": {"repeats": 1, "mean_score": 0.5, "worst_score": 0.5},
                "hit_ranking_shadow": {
                    "would_drop_benign_total": 1,
                    "missing_verdict_candidates": 0,
                    "invalid_verdict_rows": 0,
                    "per_family": {
                        "persistence_services": {
                            "candidates": 1,
                            "benign": 1,
                            "suspicious": 0,
                            "malicious": 0,
                            "no_verdict": 0,
                            "would_drop_benign": 1,
                            "leads_eventual": 1,
                        }
                    },
                },
            }
        )
        self.assertIn("Hit ranking shadow (HM-1a)", md)
        self.assertIn("persistence_services", md)
