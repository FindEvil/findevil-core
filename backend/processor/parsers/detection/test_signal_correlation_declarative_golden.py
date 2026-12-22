"""Golden fixtures: declarative correlation rules promote Signals to Correlated Findings."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from processor.parsers.detection.baseline_hunt_pack import (
    clear_baseline_hunt_caches,
    load_baseline_hunt_rules,
)
from processor.parsers.detection.correlation_rules import (
    DeclarativeCorrelationRule,
    clear_correlation_rules_cache,
    load_declarative_correlation_rules,
)
from processor.parsers.detection.finding_builder import (
    FINDING_KIND_CORRELATED,
    attach_contributing_signals,
    finding_to_api_summary,
)
from processor.parsers.detection.sigma_rule_tier import (
    SigmaAutorunTier,
    sigma_autorun_tier_from_content,
)
from processor.parsers.detection.signal_correlation import (
    SignalCluster,
    _build_correlated_finding,
    _match_declarative_rule,
    evaluate_clusters_for_promotion,
)

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "signal_correlation"

_NON_EVTX_BASELINE_PREFIXES = (
    "baseline/amcache/",
    "baseline/mft/",
    "baseline/prefetch/",
    "baseline/registry/",
    "baseline/usnjrnl/",
)


def _load_signal_fixture(name: str) -> dict:
    return json.loads((_FIXTURES / name).read_text(encoding="utf-8"))


class SignalCorrelationDeclarativeGoldenTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        clear_correlation_rules_cache()

    def _declarative_rule_for(self, basename: str) -> DeclarativeCorrelationRule:
        rules_dir = Path(__file__).resolve().parents[4] / "detections" / "correlation" / "rules"
        path = rules_dir / basename
        self.assertTrue(path.is_file(), path)
        all_rules = load_declarative_correlation_rules()
        by_id = {r.rule_id: r for r in all_rules}
        data = __import__("yaml").safe_load(path.read_text(encoding="utf-8"))
        rule_id = str(data["id"])
        rule = by_id.get(rule_id)
        self.assertIsNotNone(rule, rule_id)
        return rule

    def test_golden_manifest_promotes_correlated_findings(self):
        manifest = json.loads((_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(manifest), 2)
        for row in manifest:
            rule = self._declarative_rule_for(row["correlation_rule_basename"])
            signals = [_load_signal_fixture(name) for name in row["signal_fixtures"]]
            entity_field = rule.entity
            entity_value = signals[0]["entities"][entity_field]
            for sig in signals[1:]:
                self.assertEqual(sig["entities"][entity_field], entity_value)
            cluster = SignalCluster(
                entity_field=entity_field,
                entity_value=entity_value,
                signals=tuple(signals),
            )
            self.assertTrue(_match_declarative_rule(rule, cluster), row["name"])
            promos = evaluate_clusters_for_promotion([cluster], declarative_rules=(rule,))
            self.assertEqual(len(promos), 1, row["name"])
            self.assertEqual(promos[0][1], row["expect_promotion_rule_id"])

            finding = _build_correlated_finding(
                cluster,
                case_name="contoso",
                system_name="WS-01",
                organization_id=1,
                promotion_rule_id=promos[0][1],
                title=rule.title,
                severity_id=4,
                detection_run_id=42,
            )
            unmapped = finding["unmapped"]
            self.assertEqual(unmapped["finding_kind"], FINDING_KIND_CORRELATED)
            signal_ids = set(unmapped["signal_ids"])
            self.assertEqual(signal_ids, {s["signal_id"] for s in signals})
            self.assertEqual(
                set(unmapped["correlation_signal_rule_ids"]), {s["rule_id"] for s in signals}
            )

    def test_correlated_finding_api_summary_kind(self):
        manifest = json.loads((_FIXTURES / "manifest.json").read_text(encoding="utf-8"))
        row = manifest[0]
        rule = self._declarative_rule_for(row["correlation_rule_basename"])
        signals = [_load_signal_fixture(name) for name in row["signal_fixtures"]]
        cluster = SignalCluster(
            entity_field=rule.entity,
            entity_value=signals[0]["entities"][rule.entity],
            signals=tuple(signals),
        )
        finding = _build_correlated_finding(
            cluster,
            case_name="contoso",
            system_name="WS-01",
            organization_id=1,
            promotion_rule_id=rule.rule_id,
            title=rule.title,
            severity_id=4,
            detection_run_id=7,
        )
        summary = finding_to_api_summary(finding, finding["_id"])
        self.assertEqual(summary["finding_kind"], FINDING_KIND_CORRELATED)
        self.assertEqual(len(summary["signal_ids"]), 2)


class BaselineSignalOnlyTierTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        clear_baseline_hunt_caches()

    def test_artifact_baseline_rules_are_signal_only(self):
        for rule in load_baseline_hunt_rules():
            path = rule.source_path.replace("\\", "/")
            if path.startswith("baseline/evtx/"):
                self.assertEqual(
                    sigma_autorun_tier_from_content(rule.content),
                    SigmaAutorunTier.FINDING,
                    path,
                )
                continue
            if any(path.startswith(prefix) for prefix in _NON_EVTX_BASELINE_PREFIXES):
                self.assertEqual(
                    sigma_autorun_tier_from_content(rule.content),
                    SigmaAutorunTier.SIGNAL,
                    path,
                )

    def test_signal_only_baseline_still_compiles_after_strip(self):
        from processor.parsers.detection.sigma_esql import compile_sigma_to_esql
        from processor.parsers.detection.sigma_rule_tier import (
            strip_autorun_metadata_tags_for_compile,
        )

        sample = next(
            r
            for r in load_baseline_hunt_rules()
            if r.source_path.endswith("win_baseline_ransom_note_spray.yml")
        )
        stripped = strip_autorun_metadata_tags_for_compile(sample.content)
        self.assertNotIn("signal_only", stripped)
        result = compile_sigma_to_esql(stripped)
        self.assertTrue(result.valid, result.errors)


class ContributingSignalsHydrationGoldenTests(SimpleTestCase):
    def test_attach_contributing_signals_from_golden_ids(self):
        signals = [
            _load_signal_fixture("ntfs_extension_burst_signal.json"),
            _load_signal_fixture("ntfs_ransom_note_signal.json"),
        ]
        es_docs = {
            s["signal_id"]: {
                "signal_id": s["signal_id"],
                "rule_id": s["rule_id"],
                "rule_title": "Golden rule",
                "rule_level": s["rule_level"],
                "severity_id": s["severity_id"],
                "system_name": "WS-01",
                "source_index": "mft",
                "source_doc_id": f"src-{s['signal_id']}",
                "time": s["time"],
            }
            for s in signals
        }

        def fake_fetch(es, *, case_name, signal_ids):
            return {sid: es_docs[sid] for sid in signal_ids if sid in es_docs}

        finding_doc = {
            "unmapped": {
                "finding_kind": "correlated",
                "signal_ids": [s["signal_id"] for s in signals],
            }
        }
        summary = finding_to_api_summary(finding_doc, "corr-id-1")
        with patch(
            "processor.parsers.detection.signals_es.fetch_signals_by_ids",
            side_effect=fake_fetch,
        ):
            attach_contributing_signals(MagicMock(), case_name="contoso", summaries=[summary])
        self.assertEqual(len(summary["contributing_signals"]), 2)
        self.assertEqual(summary["contributing_signals"][0]["id"], signals[0]["signal_id"])
