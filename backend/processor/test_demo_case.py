"""Synthetic Contoso demo records. Elasticsearch is mocked."""

from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase

from processor.demo_case import (
    ALICE_SID,
    BOB_SID,
    DEMO_FOLDER,
    DEMO_HOST,
    build_evtx_actions,
    build_finding_docs,
    ensure_demo_records,
)
from processor.models import Organization, OrganizationIdentity, System


class DemoDocumentTests(TestCase):
    def test_events_are_synthetic_contoso_only(self):
        actions = build_evtx_actions()
        self.assertGreaterEqual(len(actions), 4)
        blob = " ".join(action["_source"]["search_blob"] for action in actions)
        self.assertIn("alice", blob)
        self.assertIn("bob", blob)
        self.assertIn(DEMO_HOST, blob)
        self.assertIn(DEMO_FOLDER, blob)
        self.assertNotRegex(blob, r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        ids = [action["_id"] for action in actions]
        self.assertEqual(len(ids), len(set(ids)))
        for action in actions:
            source = action["_source"]
            self.assertEqual(source["case_name"], DEMO_FOLDER)
            self.assertEqual(source["system_name"], DEMO_HOST)
            self.assertEqual(action["_index"], "evtx")
            self.assertIn("@timestamp", source)

    def test_finding_points_at_alice_on_ws01(self):
        finding = build_finding_docs()[0]
        self.assertEqual(finding["case_name"], DEMO_FOLDER)
        self.assertEqual(finding["system_name"], DEMO_HOST)
        self.assertIn("alice", finding["message"])
        self.assertEqual(finding["unmapped"]["source_index"], "evtx")
        self.assertIn("4688", finding["unmapped"]["source_doc_id"])
        self.assertNotRegex(str(finding), r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class DemoRecordTests(TestCase):
    def test_creates_org_host_and_users_once(self):
        org, system = ensure_demo_records()
        ensure_demo_records()
        self.assertEqual(Organization.objects.filter(folder_path=DEMO_FOLDER).count(), 1)
        self.assertEqual(org.name, "Contoso")
        self.assertEqual(System.objects.filter(organization=org).count(), 1)
        self.assertEqual(system.name, DEMO_HOST)
        self.assertEqual(system.domain, "contoso")
        identities = OrganizationIdentity.objects.filter(organization=org)
        self.assertEqual(
            set(identities.values_list("display_name", "sid")),
            {("alice", ALICE_SID), ("bob", BOB_SID)},
        )

    @patch("processor.demo_case.index_demo_documents", return_value=(4, 1))
    def test_command_prints_fake_data_notice(self, _index):
        from io import StringIO

        out = StringIO()
        call_command("load_demo_case", stdout=out)
        text = out.getvalue()
        self.assertIn("synthetic", text.lower())
        self.assertIn("fake", text.lower())
        self.assertIn(DEMO_HOST, text)
        self.assertTrue(Organization.objects.filter(folder_path=DEMO_FOLDER).exists())
