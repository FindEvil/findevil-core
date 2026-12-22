"""HM-2b: baseline hunt Sigma rules compile and match golden OCSF fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from django.test import SimpleTestCase

from processor.parsers.detection.baseline_hunt_pack import (
    BASELINE_HUNT_FAMILIES,
    baseline_hunt_search_args,
    clear_baseline_hunt_caches,
    compiled_esql_for_family,
    load_baseline_hunt_rules,
)
from processor.parsers.detection.baseline_hunt_sigma_eval import doc_matches_named_selection
from processor.parsers.detection.sigma_esql import compile_sigma_to_esql

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "baseline_hunt"


class BaselineHuntSigmaTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        clear_baseline_hunt_caches()

    def test_every_family_has_rules_and_compiles(self):
        rules = load_baseline_hunt_rules()
        self.assertGreaterEqual(len(rules), 14, "expected baseline rule files under detections/sigma/core/baseline")
        missing = [fam for fam in BASELINE_HUNT_FAMILIES if not compiled_esql_for_family(fam)]
        self.assertEqual(missing, [], f"compile failures for families: {missing}")
        for rule in rules:
            result = compile_sigma_to_esql(rule.content)
            self.assertTrue(result.valid, f"{rule.source_path}: {result.errors}")
            self.assertIn("from ", (result.esql or "").lower())
            self.assertNotIn("from *", (result.esql or "").lower())

    def test_baseline_search_args_use_esql_flag(self):
        specs = baseline_hunt_search_args(["WS-01"])
        self.assertTrue(specs)
        for family, args in specs:
            self.assertEqual(args.get("baseline_esql_family"), family)
            self.assertIn("indices", args)

    def test_golden_fixtures(self):
        manifest = _FIXTURES / "manifest.json"
        self.assertTrue(manifest.is_file(), manifest)
        rows = json.loads(manifest.read_text(encoding="utf-8"))
        by_path = {r.source_path.split("/")[-1]: r for r in load_baseline_hunt_rules()}
        self.assertGreaterEqual(
            len(rows),
            14,
            "expand manifest.json when adding baseline hunt selections",
        )
        for row in rows:
            rule_name = row["rule"]
            rule = by_path.get(rule_name)
            self.assertIsNotNone(rule, rule_name)
            doc = json.loads((_FIXTURES / row["fixture"]).read_text(encoding="utf-8"))
            matched = doc_matches_named_selection(doc, rule.content, row["selection"])
            self.assertEqual(
                matched,
                bool(row["expect_match"]),
                f"{rule_name} selection={row['selection']} fixture={row['fixture']}",
            )

    def test_ransom_note_paths_with_and_without_drive_prefix(self):
        mft_rule = next(
            r
            for r in load_baseline_hunt_rules()
            if r.source_path.endswith("win_baseline_ransom_note_spray.yml")
        )
        with_prefix = {
            "class_uid": 1001,
            "file": {
                "name": "HOW_TO_RECOVER.txt",
                "path": "C:/Users/alice/Documents/HOW_TO_RECOVER.txt",
            },
        }
        suffix_only = {
            "class_uid": 1001,
            "file": {
                "name": "HOW_TO_RECOVER.txt",
                "path": "/Users/alice/Documents/HOW_TO_RECOVER.txt",
            },
        }
        bare_readme = {
            "class_uid": 1001,
            "file": {"name": "README.txt", "path": "/Users/alice/Desktop/README.txt"},
        }
        self.assertTrue(
            doc_matches_named_selection(with_prefix, mft_rule.content, "selection_name")
        )
        self.assertTrue(
            doc_matches_named_selection(suffix_only, mft_rule.content, "selection_name")
        )
        self.assertFalse(
            doc_matches_named_selection(bare_readme, mft_rule.content, "selection_name")
        )