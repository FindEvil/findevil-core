"""Hayabusa Windows Event Log field aliases → EVTX index paths."""

from __future__ import annotations

from pathlib import Path

from django.test import SimpleTestCase
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from processor.parsers.ocsf import ocsf_pipeline
from processor.parsers.ocsf_field_mappings import hayabusa_event_data_field_aliases

HAYABUSA_SAMPLE = """
title: User Added To Local Administrators
id: c265cf08-27fc-5e72-b110-24672fcbebdd
status: test
logsource:
  product: windows
  service: security
detection:
  selection:
    Channel: Security
    EventID: 4732
    TargetUserName: Administrators
  condition: selection
level: medium
"""


class HayabusaFieldAliasTests(SimpleTestCase):
    def test_aliases_map_channel_and_event_id(self):
        aliases = hayabusa_event_data_field_aliases()
        self.assertEqual(aliases["Channel"], "unmapped.channel")
        self.assertEqual(aliases["EventID"], "metadata.event_code")
        self.assertEqual(aliases["NewProcessName"], "process.name")
        self.assertTrue(aliases.get("SubjectUserName", "").startswith("event_data."))

    def test_pipeline_rewrites_hayabusa_channel_eventid(self):
        rule = SigmaRule.from_yaml(HAYABUSA_SAMPLE)
        processed = ocsf_pipeline().apply(rule)
        query = str(LuceneBackend().convert(SigmaCollection([processed]))[0])
        self.assertIn("unmapped.channel:Security", query)
        self.assertIn("metadata.event_code:4732", query)
        self.assertNotIn("Channel:Security", query)

    def test_vendor_builtin_sample_translates_when_present(self):
        sample = (
            Path(__file__).resolve().parents[4]
            / "detections"
            / "vendor"
            / "hayabusa-rules"
            / "sigma"
            / "builtin"
            / "security"
            / "win_security_user_added_to_local_administrators.yml"
        )
        if not sample.is_file():
            self.skipTest("hayabusa-rules vendor checkout not present")
        rule = SigmaRule.from_yaml(sample.read_text(encoding="utf-8"))
        processed = ocsf_pipeline().apply(rule)
        query = str(LuceneBackend().convert(SigmaCollection([processed]))[0])
        self.assertIn("unmapped.channel:Security", query)
        self.assertIn("metadata.event_code:4732", query)
