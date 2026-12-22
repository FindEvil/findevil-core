"""Validate a Sigma detection rule (YAML) and optionally test against an OCSF fixture."""

from __future__ import annotations

import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from processor.parsers.detection.import_rules import validate_rule_content_size
from processor.parsers.detection.sigma_engine import SigmaRuleEngine, inject_tenant_scope


def _doc_matches_query(doc: dict, query: dict) -> bool:
    """Minimal in-memory matcher for unit-style validation (mirrors parity tests)."""

    def match_clause(clause: dict, source: dict) -> bool:
        if "term" in clause:
            for field, value in clause["term"].items():
                parts = field.split(".")
                cur: object = source
                for part in parts:
                    if not isinstance(cur, dict):
                        return False
                    cur = cur.get(part)
                if cur != value and str(cur) != str(value):
                    return False
            return True
        if "query_string" in clause:
            qs = clause["query_string"].get("query", "")
            script = (source.get("script") or {}).get("script_content") or ""
            # crude contains check for wildcard patterns *foo*
            token = qs.replace("\\", "")
            for part in token.split("AND"):
                part = part.strip()
                if "script.script_content:" in part:
                    needle = part.split("script.script_content:", 1)[1].strip("*")
                    if needle and needle.lower() not in script.lower():
                        return False
            return True
        if "bool" in clause:
            b = clause["bool"]
            for sub in b.get("must") or []:
                if not match_clause(sub, source):
                    return False
            return True
        if "range" in clause:
            return True
        return True

    if "bool" in query:
        for sub in query["bool"].get("must") or []:
            if not match_clause(sub, doc):
                return False
        return True
    return match_clause(query, doc)


class Command(BaseCommand):
    help = "Validate Sigma YAML rule translation and optional fixture match."

    def add_arguments(self, parser):
        parser.add_argument("rule_path", type=str, help="Path to Sigma .yml rule")
        parser.add_argument(
            "--fixture",
            type=str,
            help="OCSF JSON fixture to test against (expects match or no-match).",
        )
        parser.add_argument(
            "--expect-match",
            action="store_true",
            help="Require fixture to match translated query.",
        )
        parser.add_argument(
            "--case-name",
            type=str,
            default="test-case",
            help="case_name for scoped query preview.",
        )

    def handle(self, *args, **options):
        rule_path = Path(options["rule_path"])
        if not rule_path.is_file():
            raise CommandError(f"Rule file not found: {rule_path}")

        content = rule_path.read_text(encoding="utf-8")
        validate_rule_content_size(content)

        class _Det:
            type = "sigma"
            is_enabled = True
            content = content
            name = rule_path.stem

            def stable_rule_id(self):
                from processor.parsers.detection.import_rules import parse_sigma_yaml_id

                return parse_sigma_yaml_id(content) or rule_path.stem

        engine = SigmaRuleEngine()
        if not engine.supported(_Det()):
            raise CommandError("Rule unsupported or invalid Sigma YAML")

        translated = engine.translate(_Det())
        scoped = inject_tenant_scope(translated["es_query"], case_name=options["case_name"])

        self.stdout.write(
            self.style.SUCCESS(f"Rule: {translated['title']} ({translated['rule_id']})")
        )
        self.stdout.write(json.dumps(scoped, indent=2))

        fixture_path = options.get("fixture")
        if fixture_path:
            doc = json.loads(Path(fixture_path).read_text(encoding="utf-8"))
            doc.setdefault("case_name", options["case_name"])
            doc.setdefault("type", "evtx")
            matched = _doc_matches_query(doc, scoped)
            if options["expect_match"] and not matched:
                raise CommandError("Fixture did not match translated query")
            if not options["expect_match"] and matched:
                self.stdout.write(self.style.WARNING("Fixture matched (informational)"))
            else:
                self.stdout.write(self.style.SUCCESS(f"Fixture match={matched}"))
