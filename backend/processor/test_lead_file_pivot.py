"""Lead-conditioned file / artifact pivot (not blind MFT)."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.case_packaging import package_triage_leads_into_case
from enterprise.investigation_assistant.host_pivot_hunt import PivotHuntResult
from enterprise.investigation_assistant.lead_file_pivot import (
    LeadFileFacts,
    LeadFilePivotResult,
    build_filename_search_args,
    build_lead_file_search_args,
    build_path_search_args,
    extract_basenames_from_text,
    extract_lead_file_facts,
    is_plausible_lead_basename,
    run_lead_file_pivot_hunt,
)
from enterprise.investigation_assistant.tools.executors import ToolContext
from processor.models import InvestigationLead, Organization
from processor.test_tenant_permissions import make_tenant


class LeadFilePivotUnitTests(TestCase):
    def test_extract_basename_from_path_and_bare_name(self):
        text = r"Dropped C:\Users\alice\Downloads\drop.ps1 and also evil.bat on disk"
        names = extract_basenames_from_text(text)
        self.assertIn("drop.ps1", names)
        self.assertIn("evil.bat", names)

    def test_rejects_url_tail_load_php(self):
        self.assertFalse(is_plausible_lead_basename("load.php"))
        text = "Stager downloaded from https://203.0.113.50/load.php then ran"
        names = extract_basenames_from_text(text)
        self.assertNotIn("load.php", names)

    def test_rejects_known_tool_as_filename(self):
        names = extract_basenames_from_text("Invoke-WMIExec tooling on WS-01")
        self.assertEqual(names, [])

    def test_facts_from_lead_with_file_host_times(self):
        lead = type(
            "L",
            (),
            {
                "title": "drop.ps1 staging on WS-01",
                "summary": r"Observed C:\Windows\Temp\drop.ps1 written by contoso\alice",
                "citations": [
                    {
                        "type": "document",
                        "id": "doc-1",
                        "index": "evtx-v2",
                        "label": "Event 4104 · WS-01.contoso.com",
                        "time": "2026-07-01T12:00:00Z",
                    },
                    {
                        "type": "document",
                        "id": "doc-2",
                        "index": "evtx-v2",
                        "time": "2026-07-01T12:30:00Z",
                    },
                ],
            },
        )()
        facts = extract_lead_file_facts([lead])
        self.assertIn("drop.ps1", facts.basenames)
        self.assertEqual(facts.host, "WS-01")
        self.assertTrue(facts.has_window)
        self.assertEqual(facts.account_leaf, "alice")
        self.assertTrue(facts.staging_seeds)
        self.assertTrue(facts.should_run())

    def test_skip_without_basename_or_host_window(self):
        lead = type(
            "L",
            (),
            {
                "title": "Suspicious activity",
                "summary": "No file names here",
                "citations": [],
            },
        )()
        facts = extract_lead_file_facts([lead])
        self.assertFalse(facts.should_run())
        self.assertEqual(build_lead_file_search_args(facts), [])

    def test_filename_search_dsl_shape(self):
        facts = LeadFileFacts(
            basenames=["drop.ps1"],
            host="WS-01",
            window_start="2026-07-01T11:30:00Z",
            window_end="2026-07-01T13:00:00Z",
        )
        keyed = build_filename_search_args(facts)
        self.assertEqual(len(keyed), 1)
        key, body = keyed[0]
        self.assertEqual(key, "filename:drop.ps1")
        self.assertEqual(
            body["indices"],
            ["mft", "usnjrnl", "prefetch", "lnk", "jumplist", "amcache", "shellbags"],
        )
        self.assertEqual(body["size"], 8)
        dumped = str(body)
        self.assertIn("drop.ps1", dumped)
        self.assertIn("WS-01", dumped)
        self.assertIn("@timestamp", dumped)
        self.assertIn("2026-07-01T11:30:00Z", dumped)

    def test_path_hunt_requires_host_and_window(self):
        no_window = LeadFileFacts(
            basenames=[],
            host="WS-01",
            account_leaf="alice",
            staging_seeds=list(),
        )
        self.assertEqual(build_path_search_args(no_window), [])

        with_window = LeadFileFacts(
            basenames=[],
            host="WS-01",
            window_start="2026-07-01T11:30:00Z",
            window_end="2026-07-01T13:00:00Z",
            account_leaf="alice",
            staging_seeds=["\\Windows\\Temp\\"],
        )
        keyed = build_path_search_args(with_window)
        self.assertEqual(len(keyed), 1)
        _key, body = keyed[0]
        self.assertEqual(body["indices"], ["mft"])
        dumped = str(body)
        self.assertIn("Users", dumped)
        self.assertIn("alice", dumped)
        self.assertIn("Windows", dumped)
        self.assertIn("Temp", dumped)
        phrases = [
            clause.get("match_phrase", {}).get("search_blob")
            for clause in body["query"]["bool"]["must"][1]["bool"]["should"]
            if isinstance(clause, dict) and "match_phrase" in clause
        ]
        self.assertIn("\\Users\\alice\\", phrases)
        self.assertIn("\\Windows\\Temp\\", phrases)

    def test_run_hunt_merges_citations(self):
        lead = type(
            "L",
            (),
            {
                "title": "drop.ps1 on WS-01",
                "summary": "File drop.ps1 observed",
                "citations": [
                    {
                        "type": "document",
                        "id": "evtx-1",
                        "index": "evtx-v2",
                        "time": "2026-07-01T12:00:00Z",
                        "label": "Event 4104 · WS-01",
                    }
                ],
            },
        )()
        calls: list[tuple[str, dict]] = []

        def _exec(name: str, arguments: dict) -> dict:
            calls.append((name, arguments))
            return {
                "status": "ok",
                "name": name,
                "_result_for_model": {
                    "hits": [
                        {
                            "_id": "mft-1",
                            "_index": "mft-v2",
                            "@timestamp": "2026-07-01T12:05:00Z",
                            "search_blob": r"C:\Windows\Temp\drop.ps1",
                        }
                    ]
                },
            }

        result = run_lead_file_pivot_hunt(
            leads=[lead],
            execute_search=_exec,
            organization_id=1,
        )
        self.assertFalse(result.skipped)
        self.assertTrue(calls)
        self.assertEqual(calls[0][0], "search_org")
        self.assertGreaterEqual(len(result.citations), 1)
        self.assertEqual(result.citations[0]["id"], "mft-1")
        self.assertIn("drop.ps1", result.citations[0]["label"])

    def test_run_hunt_skips_insufficient_facts(self):
        lead = type(
            "L",
            (),
            {"title": "Noise", "summary": "nothing useful", "citations": []},
        )()
        result = run_lead_file_pivot_hunt(
            leads=[lead],
            execute_search=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no search")),
        )
        self.assertEqual(result.skipped, "insufficient_facts")
        self.assertEqual(result.citations, [])


@override_settings(
    INVESTIGATION_CASES_ENABLED=True,
    INVESTIGATION_ASSISTANT_ENABLED=True,
)
class LeadFilePivotPackagingTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso File Pivot",
            folder_path="contoso_file_pivot",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("file_pivot_user", self.org)

    def test_packaging_merges_file_pivot_citations(self):
        from processor.models import InvestigationCase

        lead = InvestigationLead.objects.create(
            id="lead_file_pivot_1",
            organization=self.org,
            title="drop.ps1 on WS-01",
            summary="Observed drop.ps1",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user,
            severity_hint="high",
            citations=[
                {
                    "type": "document",
                    "id": "evtx-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01",
                    "time": "2026-07-01T12:00:00Z",
                    "organization_id": self.org.id,
                }
            ],
        )
        pivot = PivotHuntResult(
            pivot_coverage=True,
            hosts=["WS-01"],
            citations=[
                {
                    "type": "document",
                    "id": "evtx-auth",
                    "index": "evtx-v2",
                    "label": "EVTX 4624 logon on WS-01",
                    "organization_id": self.org.id,
                }
            ],
        )
        file_pivot = LeadFilePivotResult(
            citations=[
                {
                    "type": "document",
                    "id": "mft-drop",
                    "index": "mft-v2",
                    "label": "File artifact drop.ps1 on WS-01",
                    "time": "2026-07-01T12:05:00Z",
                    "organization_id": self.org.id,
                }
            ],
            basenames=["drop.ps1"],
            host="WS-01",
            searches_run=["filename:drop.ps1"],
            hit_counts={"filename:drop.ps1": 1},
        )
        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            cases_enabled=True,
            leads_enabled=True,
        )
        pack = package_triage_leads_into_case(
            ctx=ctx,
            proposed_lead_ids=[lead.id],
            tool_summaries=[
                {
                    "name": "propose_lead",
                    "status": "ok",
                    "_result_for_model": {"lead_id": lead.id},
                }
            ],
            pivot_result=pivot,
            file_pivot_result=file_pivot,
        )
        self.assertTrue(pack.get("created"))
        case = InvestigationCase.objects.get(id=pack["case_id"])
        cit_ids = {str(c.get("id")) for c in (case.evidence_citations or []) if isinstance(c, dict)}
        self.assertIn("mft-drop", cit_ids)
        self.assertIn("evtx-auth", cit_ids)
        hist = " ".join(case.history_entries.values_list("summary", flat=True))
        self.assertIn("Lead file pivot", hist)
