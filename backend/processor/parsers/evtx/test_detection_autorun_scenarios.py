"""Golden scenario tests for detection autoruns (AC-010 through AC-014)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import TestCase

from processor.models import Organization, ProcessedFile, System
from processor.parsers.detection.autorun import run_detection_autorun_for_scope
from processor.parsers.detection.import_rules import import_sigma_rule_from_yaml
from processor.parsers.detection.sigma_engine import SigmaRuleEngine

DOSSIERS = Path(__file__).resolve().parent / "event_dossiers"

RULE_WMIEXEC = """
title: Potentially Malicious PwSh
id: 73be1519-4648-4ed7-b305-605504afc242
status: test
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Invoke-WMIExec'
  condition: selection
level: high
"""

RULE_BENIGN = """
title: CL Utility Script
id: 33333333-3333-3333-3333-333333333333
status: test
logsource:
  product: windows
  category: ps_script
detection:
  selection:
    ScriptBlockText|contains: 'Microsoft CL_Utility.ps1'
  condition: selection
level: informational
"""


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class DetectionAutorunScenarioTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="ScenarioOrg", folder_path="ScenarioOrg")
        self.system = System.objects.create(
            organization=self.org, name="host", folder_path="host"
        )
        self.pf = ProcessedFile.objects.create(
            system=self.system,
            file_path="/tmp/scenario.evtx",
            parser_name="evtx",
            status="COMPLETED",
        )

    def _add_rule(self, yaml_content: str):
        det, _ = import_sigma_rule_from_yaml(
            yaml_content,
            source_path="builtin/scenario.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        return det

    @patch("processor.parsers.detection.autorun.bulk_upsert_findings")
    @patch("processor.parsers.detection.autorun.purge_incompatible_findings")
    @patch("processor.parsers.detection.autorun.reassemble_4104_fragments")
    @patch("processor.parsers.detection.autorun.elasticsearch_client_from_settings")
    @patch("processor.parsers.detection.autorun.EVTXParser")
    def test_ac011_wmiexec_scenario(
        self, mock_parser, mock_es_factory, mock_reasm, mock_purge, mock_bulk
    ):
        self._add_rule(RULE_WMIEXEC)
        doc = _load_json(DOSSIERS / "4104" / "sample_powershell_4104_ocsf.json")
        doc["script"]["script_content"] = "function Invoke-WMIExec { ... }"
        es = MagicMock()
        mock_es_factory.return_value = es
        es.search.return_value = {
            "hits": {
                "total": {"value": 1},
                "hits": [{"_id": "frag1", "_source": doc}],
            }
        }
        mock_bulk.return_value = (1, 0)

        run = run_detection_autorun_for_scope(
            organization_id=self.org.id,
            system_id=self.system.id,
            processed_file_id=self.pf.id,
        )
        self.assertIn(run.status, ("completed", "partial"))
        mock_reasm.assert_called_once()

    def test_ac014_multi_rule_distinct_ids(self):
        d1, _ = import_sigma_rule_from_yaml(
            RULE_WMIEXEC,
            source_path="builtin/r1.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        d2, _ = import_sigma_rule_from_yaml(
            RULE_WMIEXEC.replace("73be1519", "88888888-8888-8888-8888-888888888888"),
            source_path="builtin/r2.yml",
            source_repo="https://github.com/Yamato-Security/hayabusa-rules",
        )
        self.assertNotEqual(d1.stable_rule_id(), d2.stable_rule_id())

    def test_ac013_benign_informational(self):
        det, _ = import_sigma_rule_from_yaml(RULE_BENIGN, source_path="benign.yml")
        translated = SigmaRuleEngine().translate(det)
        self.assertEqual(translated["level"], "informational")
