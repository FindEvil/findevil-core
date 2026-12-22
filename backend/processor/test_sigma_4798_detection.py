"""Tests for curated Security 4798 Sigma detection (Forenza-style)."""

from __future__ import annotations

from pathlib import Path

from django.test import TestCase

from processor.parsers.detection.import_rules import import_sigma_rule_from_yaml
from processor.parsers.detection.sigma_engine import (
    SigmaRuleEngine,
    is_evtx_compatible_sigma_content,
)
from processor.parsers.ocsf_field_mappings import (
    HAYABUSA_WINDOWS_FIELD_ALIASES,
    SIGMA_SECURITY_EVENTDATA_TO_OCSF,
)

_RULE_PATH = (
    Path(__file__).resolve().parents[2]
    / "detections"
    / "sigma"
    / "core"
    / "security"
    / "win_security_4798_suspicious_local_group_enum.yml"
)


class Security4798SigmaDetectionTest(TestCase):
    def test_rule_file_exists_and_is_evtx_compatible(self) -> None:
        self.assertTrue(_RULE_PATH.is_file(), msg=str(_RULE_PATH))
        content = _RULE_PATH.read_text(encoding="utf-8")
        self.assertTrue(is_evtx_compatible_sigma_content(content))
        self.assertIn("4798", content)
        self.assertIn("SharpHound", content)
        self.assertIn("CallerProcessName", content)

    def test_caller_process_field_maps_to_ocsf_process_path(self) -> None:
        self.assertEqual(
            SIGMA_SECURITY_EVENTDATA_TO_OCSF.get("CallerProcessName"),
            "process.file.path",
        )
        self.assertEqual(
            HAYABUSA_WINDOWS_FIELD_ALIASES.get("CallerProcessName"),
            "process.file.path",
        )
        self.assertEqual(
            SIGMA_SECURITY_EVENTDATA_TO_OCSF.get("EventID"),
            "metadata.event_code",
        )

    def test_rule_translates_to_es_query(self) -> None:
        content = _RULE_PATH.read_text(encoding="utf-8")
        detection, _created = import_sigma_rule_from_yaml(
            content,
            source_repo="local",
            source_path=str(_RULE_PATH),
        )
        translated = SigmaRuleEngine().translate(detection)
        self.assertEqual(translated["level"], "high")
        es_query = translated["es_query"]
        qtext = str(es_query)
        self.assertTrue(
            "4798" in qtext or "metadata.event_code" in qtext,
            msg=qtext[:800],
        )
        self.assertTrue(
            "process.file.path" in qtext or "SharpHound" in qtext or "CallerProcessName" in qtext,
            msg=qtext[:800],
        )
