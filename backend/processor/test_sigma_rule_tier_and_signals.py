"""Sigma autorun tier metadata and signal emission unit tests."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.parsers.detection.sigma_esql import compile_sigma_to_esql
from processor.parsers.detection.sigma_rule_tier import (
    SigmaAutorunTier,
    sigma_autorun_tier_from_content,
    sigma_rule_eligible_for_post_parse_autorun,
    strip_autorun_metadata_tags_for_compile,
)
from processor.parsers.detection.signal_emission import (
    build_detection_signal,
    emit_detection_signals,
)

MFT_SIGMA = (
    "title: MFT rule\n"
    "id: 33333333-4444-5555-6666-777777777777\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "detection:\n"
    "  selection:\n"
    "    file.path|contains: 'temp'\n"
    "  condition: selection\n"
    "level: high\n"
)

SIGNAL_ONLY_SIGMA = (
    "title: Context Only\n"
    "id: 22222222-3333-4444-5555-666666666666\n"
    "tags:\n"
    "  - signal_only\n"
    "logsource:\n"
    "  product: windows\n"
    "  category: mft\n"
    "detection:\n"
    "  selection:\n"
    "    file.path|contains: 'temp'\n"
    "  condition: selection\n"
    "level: low\n"
)


class SigmaRuleTierTests(TestCase):
    def test_untagged_rule_is_finding_tier_and_eligible(self):
        self.assertEqual(
            sigma_autorun_tier_from_content(MFT_SIGMA),
            SigmaAutorunTier.FINDING,
        )
        self.assertTrue(sigma_rule_eligible_for_post_parse_autorun(MFT_SIGMA))

    def test_autorun_post_parse_false_skipped(self):
        yaml_body = MFT_SIGMA.replace(
            "level: high",
            "tags:\n  - autorun.post_parse:false",
        )
        self.assertEqual(
            sigma_autorun_tier_from_content(yaml_body),
            SigmaAutorunTier.FINDING,
        )
        self.assertFalse(sigma_rule_eligible_for_post_parse_autorun(yaml_body))

    def test_signal_only_tier_eligible_for_autorun(self):
        self.assertEqual(
            sigma_autorun_tier_from_content(SIGNAL_ONLY_SIGMA),
            SigmaAutorunTier.SIGNAL,
        )
        self.assertTrue(sigma_rule_eligible_for_post_parse_autorun(SIGNAL_ONLY_SIGMA))

    def test_strip_metadata_tags_allows_esql_compile(self):
        stripped = strip_autorun_metadata_tags_for_compile(SIGNAL_ONLY_SIGMA)
        self.assertNotIn("signal_only", stripped)
        result = compile_sigma_to_esql(SIGNAL_ONLY_SIGMA)
        self.assertTrue(result.valid, result.errors)
        self.assertEqual(result.index, "mft")

    def test_strip_metadata_tags_multi_doc_baseline_still_compiles(self):
        path = (
            Path(__file__).resolve().parents[3]
            / "detections/sigma/core/baseline/mft/win_baseline_ransom_note_spray.yml"
        )
        if not path.is_file():
            self.skipTest(f"missing {path}")
        content = path.read_text(encoding="utf-8")
        self.assertIn("signal_only", content)
        stripped = strip_autorun_metadata_tags_for_compile(content)
        self.assertNotIn("signal_only", stripped)
        self.assertIn("---", stripped)
        result = compile_sigma_to_esql(content)
        self.assertTrue(result.valid, result.errors)

    def test_build_detection_signal_shape(self):
        translated = {
            "rule_id": "22222222-3333-4444-5555-666666666666",
            "title": "Context Only",
            "level": "low",
        }
        hit = {"_id": "doc-1", "_source": {"time": 1704192686000}}
        signal = build_detection_signal(
            translated,
            hit,
            case_name="contoso",
            system_name="WS-01",
            source_index="mft",
            rule_engine="esql",
            detection_run_id=99,
        )
        self.assertEqual(signal["tier"], "signal")
        self.assertEqual(signal["source_doc_id"], "doc-1")
        self.assertEqual(signal["detection_run_id"], 99)
        self.assertIsNone(signal["correlated_finding_id"])

    @patch("processor.parsers.detection.signal_emission.bulk_upsert_signals")
    def test_emit_detection_signals_never_touches_findings(self, mock_bulk):
        mock_bulk.return_value = (2, 0)
        emitted = emit_detection_signals(
            MagicMock(),
            [{"signal_id": "a"}, {"signal_id": "b"}],
            detection_run_id=7,
        )
        self.assertEqual(emitted, 2)
        mock_bulk.assert_called_once()
        self.assertEqual(mock_bulk.call_args[0][1][0]["detection_run_id"], 7)
