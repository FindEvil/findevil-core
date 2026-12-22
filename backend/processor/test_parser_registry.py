"""Scanner YAML parser keys must be registered for Celery dispatch."""

from __future__ import annotations

from django.test import SimpleTestCase

from processor.parser_registry import resolve_parser
from processor.scanner_discovery import find_scanner_configs


class ParserRegistryTests(SimpleTestCase):
    def test_activities_cache2es_resolves(self):
        module_path, class_name = resolve_parser("activities_cache2es")
        self.assertEqual(
            module_path,
            "processor.parsers.activities_cache.activities_cache2es",
        )
        self.assertEqual(class_name, "ActivitiesCacheParser")

    def test_mpenginedb2es_resolves(self):
        module_path, class_name = resolve_parser("mpenginedb2es")
        self.assertEqual(
            module_path,
            "processor.parsers.defender.mpenginedb.mpenginedb2es",
        )
        self.assertEqual(class_name, "MpEngineDbParser")
        module_path, class_name = resolve_parser("mpenginedb")
        self.assertEqual(class_name, "MpEngineDbParser")

    def test_srum2es_resolves(self):
        module_path, class_name = resolve_parser("srum2es")
        self.assertEqual(module_path, "processor.parsers.srum.srum2es")
        self.assertEqual(class_name, "SRUMParser")

    def test_jumplist2es_resolves(self):
        module_path, class_name = resolve_parser("jumplist2es")
        self.assertEqual(
            module_path,
            "processor.parsers.shellitems.jump_lists.jumplist2es",
        )
        self.assertEqual(class_name, "JumpListParser")

    def test_unknown_parser_message_matches_worker(self):
        with self.assertRaises(ValueError) as ctx:
            resolve_parser("not_a_real_parser")
        self.assertEqual(str(ctx.exception), "Unknown parser: not_a_real_parser")

    def test_every_scanner_yaml_parser_is_registered(self):
        missing: list[str] = []
        for info in find_scanner_configs().values():
            parser = (info.get("config") or {}).get("parser")
            if not parser:
                continue
            try:
                resolve_parser(parser)
            except ValueError:
                missing.append(parser)
        self.assertEqual(missing, [])
