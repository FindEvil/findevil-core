"""Unit tests for SC-3 signal correlation engine."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase, override_settings

from processor.parsers.detection.correlation_rules import (
    DeclarativeCorrelationRule,
    clear_correlation_rules_cache,
    load_declarative_correlation_rules,
)
from processor.parsers.detection.signal_correlation import (
    SignalCluster,
    _build_entity_groups,
    _union_find_clusters,
    compute_correlated_finding_doc_id,
    evaluate_clusters_for_promotion,
    run_signal_correlation_for_host_scope,
)


def _signal(
    *,
    signal_id: str,
    rule_id: str,
    time_ms: int,
    entities: dict[str, str],
) -> dict:
    return {
        "signal_id": signal_id,
        "rule_id": rule_id,
        "time": time_ms,
        "severity_id": 3,
        "rule_level": "medium",
        "entities": entities,
    }


class CorrelationClusteringTests(SimpleTestCase):
    def test_union_find_links_transitive_window(self):
        base = 1_700_000_000_000
        signals = [
            _signal(
                signal_id="a",
                rule_id="r1",
                time_ms=base,
                entities={"file_path": "C:\\evil.exe"},
            ),
            _signal(
                signal_id="b",
                rule_id="r2",
                time_ms=base + 15 * 60 * 1000,
                entities={"file_path": "C:\\evil.exe"},
            ),
            _signal(
                signal_id="c",
                rule_id="r3",
                time_ms=base + 28 * 60 * 1000,
                entities={"file_path": "C:\\evil.exe"},
            ),
        ]
        chunks = _union_find_clusters(signals, 30 * 60 * 1000)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(len(chunks[0]), 3)

    def test_entity_groups_split_distant_times(self):
        base = 1_700_000_000_000
        signals = [
            _signal(
                signal_id="a",
                rule_id="r1",
                time_ms=base,
                entities={"file_path": "C:\\evil.exe"},
            ),
            _signal(
                signal_id="b",
                rule_id="r2",
                time_ms=base + 90 * 60 * 1000,
                entities={"file_path": "C:\\evil.exe"},
            ),
        ]
        clusters = _build_entity_groups(signals, 30 * 60 * 1000)
        self.assertEqual(len(clusters), 0)


class CorrelationPromotionTests(SimpleTestCase):
    def test_declarative_rule_wins_over_threshold(self):
        rule = DeclarativeCorrelationRule(
            rule_id="decl-1",
            version=1,
            title="Pair rule",
            require_rule_ids=("r1", "r2"),
            entity="file_path",
            time_window_minutes=30,
            severity_id=None,
        )
        base = 1_700_000_000_000
        cluster = SignalCluster(
            entity_field="file_path",
            entity_value="C:\\evil.exe",
            signals=(
                _signal(
                    signal_id="s1",
                    rule_id="r1",
                    time_ms=base,
                    entities={"file_path": "C:\\evil.exe"},
                ),
                _signal(
                    signal_id="s2",
                    rule_id="r2",
                    time_ms=base + 1000,
                    entities={"file_path": "C:\\evil.exe"},
                ),
                _signal(
                    signal_id="s3",
                    rule_id="r3",
                    time_ms=base + 2000,
                    entities={"file_path": "C:\\evil.exe"},
                ),
            ),
        )
        promos = evaluate_clusters_for_promotion([cluster], declarative_rules=(rule,))
        self.assertEqual(len(promos), 1)
        self.assertEqual(promos[0][1], "decl-1")

    @override_settings(SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD=3)
    def test_threshold_requires_distinct_rules(self):
        base = 1_700_000_000_000
        cluster = SignalCluster(
            entity_field="user_account",
            entity_value="contoso\\alice",
            signals=tuple(
                _signal(
                    signal_id=f"s{i}",
                    rule_id=f"r{i}",
                    time_ms=base + i * 1000,
                    entities={"user_account": "contoso\\alice"},
                )
                for i in range(3)
            ),
        )
        promos = evaluate_clusters_for_promotion([cluster], declarative_rules=())
        self.assertEqual(len(promos), 1)
        self.assertEqual(promos[0][1], "multi_signal_threshold")

    @override_settings(SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD=3)
    def test_unpromoted_cluster_stays_below_threshold(self):
        base = 1_700_000_000_000
        cluster = SignalCluster(
            entity_field="file_path",
            entity_value="C:\\ok.exe",
            signals=(
                _signal(
                    signal_id="s1",
                    rule_id="r1",
                    time_ms=base,
                    entities={"file_path": "C:\\ok.exe"},
                ),
                _signal(
                    signal_id="s2",
                    rule_id="r1",
                    time_ms=base + 1000,
                    entities={"file_path": "C:\\ok.exe"},
                ),
            ),
        )
        self.assertEqual(evaluate_clusters_for_promotion([cluster], declarative_rules=()), [])


class CorrelatedFindingIdTests(SimpleTestCase):
    def test_deterministic_doc_id(self):
        a = compute_correlated_finding_doc_id(
            case_name="contoso",
            system_name="WS-01",
            promotion_rule_id="multi_signal_threshold",
            entity_field="file_path",
            entity_value="C:\\evil.exe",
        )
        b = compute_correlated_finding_doc_id(
            case_name="contoso",
            system_name="WS-01",
            promotion_rule_id="multi_signal_threshold",
            entity_field="file_path",
            entity_value="C:\\evil.exe",
        )
        self.assertEqual(a, b)
        self.assertEqual(len(a), 64)


class CorrelationRulesLoaderTests(SimpleTestCase):
    def test_repo_correlation_rules_parse(self):
        clear_correlation_rules_cache()
        rules = load_declarative_correlation_rules()
        self.assertGreaterEqual(len(rules), 2)
        self.assertTrue(all(r.require_rule_ids for r in rules))


class CorrelationScopeIntegrationTests(TestCase):
    @patch("processor.parsers.detection.signal_correlation.bulk_update_signal_correlation_links")
    @patch("processor.parsers.detection.signal_correlation.bulk_upsert_findings")
    @patch("processor.parsers.detection.signal_correlation.list_signals_for_host")
    @patch("processor.parsers.detection.signal_correlation.ensure_findings_index_and_alias")
    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    def test_scope_upserts_finding_and_links_signals(
        self,
        mock_es_client,
        _ensure_findings,
        mock_list_signals,
        mock_bulk_findings,
        mock_bulk_links,
    ):
        from processor.models import Organization, System

        mock_es_client.return_value = MagicMock()
        mock_bulk_findings.return_value = (1, 0)
        mock_bulk_links.return_value = 3

        org = Organization.objects.create(name="Org", folder_path="org-corr")
        system = System.objects.create(organization=org, name="HOST-A")

        base = 1_700_000_000_000
        mock_list_signals.return_value = [
            _signal(
                signal_id="sig-1",
                rule_id="r1",
                time_ms=base,
                entities={"file_path": "C:\\Users\\Public\\evil.exe"},
            ),
            _signal(
                signal_id="sig-2",
                rule_id="r2",
                time_ms=base + 5000,
                entities={"file_path": "C:\\Users\\Public\\evil.exe"},
            ),
            _signal(
                signal_id="sig-3",
                rule_id="r3",
                time_ms=base + 10_000,
                entities={"file_path": "C:\\Users\\Public\\evil.exe"},
            ),
        ]

        with override_settings(SIGNAL_CORRELATION_MULTI_SIGNAL_THRESHOLD=3):
            result = run_signal_correlation_for_host_scope(
                organization_id=org.id,
                system_id=system.id,
                detection_run_id=99,
            )

        self.assertEqual(result["promoted"], 1)
        self.assertEqual(result["signals_linked"], 3)
        mock_bulk_findings.assert_called_once()
        finding = mock_bulk_findings.call_args[0][1][0]
        self.assertEqual(finding["unmapped"]["finding_kind"], "correlated")
        self.assertEqual(len(finding["unmapped"]["signal_ids"]), 3)
        finding_id = finding["_id"]
        links = mock_bulk_links.call_args[0][1]
        self.assertTrue(all(v == finding_id for v in links.values()))
