"""Deterministic same-host pivot hunts before case packaging."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.case_narrative import (
    build_case_fact_sheet,
    build_mdr_case_summary,
)
from enterprise.investigation_assistant.case_packaging import package_triage_leads_into_case
from enterprise.investigation_assistant.host_pivot_hunt import (
    PivotHuntResult,
    build_pivot_search_args,
    hit_shows_live_use,
    hosts_and_tools_from_leads,
    is_plausible_hostname,
    root_triage_can_finish,
    run_host_pivot_hunt,
)
from enterprise.investigation_assistant.tools.executors import ToolContext
from processor.models import (
    InvestigationCase,
    InvestigationLead,
    InvestigationTriageJob,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


class HostPivotHuntUnitTests(TestCase):
    def test_hosts_and_tools_from_leads(self):
        leads = [
            type(
                "L",
                (),
                {
                    "title": "Invoke-WMIExec tooling on WS-01",
                    "summary": "VirusTotal detection 28/63",
                    "citations": [],
                },
            )(),
            type(
                "L",
                (),
                {
                    "title": "Invoke-WMIExec on WS-01",
                    "summary": "FileVault reconstruction",
                    "citations": [],
                },
            )(),
        ]
        pairs = hosts_and_tools_from_leads(leads)
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0]["host"], "WS-01")
        self.assertEqual(pairs[0]["tool"], "Invoke-WMIExec")

    def test_rejects_filler_host_the_uses_citation_fqdn(self):
        self.assertFalse(is_plausible_hostname("the"))
        self.assertFalse(is_plausible_hostname("investigated"))
        self.assertFalse(is_plausible_hostname("load.php"))
        self.assertFalse(is_plausible_hostname("payload.exe"))
        from enterprise.investigation_assistant.host_pivot_hunt import is_internal_ipv4

        self.assertFalse(is_plausible_hostname("www.virustotal.com"))
        self.assertFalse(is_plausible_hostname("virustotal.com"))
        # Public / documentation C2 IPs are not evidence hosts.
        self.assertFalse(is_plausible_hostname("203.0.113.50"))
        self.assertFalse(is_plausible_hostname("203.0.113.50"))
        self.assertFalse(is_internal_ipv4("203.0.113.50"))
        # RFC 1918 / link-local may appear as lateral targets / host keys.
        self.assertTrue(is_internal_ipv4("10.0.0.55"))
        self.assertTrue(is_internal_ipv4("192.168.1.10"))
        self.assertTrue(is_internal_ipv4("172.16.4.2"))
        self.assertTrue(is_plausible_hostname("10.0.0.55"))
        self.assertTrue(is_plausible_hostname("WS-01"))
        self.assertTrue(is_plausible_hostname("WS-01.contoso.com"))
        lead = type(
            "L",
            (),
            {
                "title": "Invoke-WMIExec tooling on the",
                "summary": "On the investigated host, tooling was present.",
                "citations": [
                    {
                        "type": "document",
                        "id": "doc-1",
                        "index": "evtx-v2",
                        "label": "Event 4104 · WS-01.contoso.com",
                    }
                ],
            },
        )()
        pairs = hosts_and_tools_from_leads([lead])
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0]["host"], "WS-01")

    def test_mdr_after_pivot_does_not_tell_analyst_to_rerun_same_hunt(self):
        lead = type(
            "L",
            (),
            {
                "title": "Invoke-WMIExec tooling on WS-01",
                "summary": "Observed tooling.",
                "citations": [],
            },
        )()
        sheet = build_case_fact_sheet(
            [lead],
            pivot_facts={
                "live_use_found": False,
                "pivot_coverage": True,
                "auth_hits": 2,
                "persistence_hits": 1,
                "encoded_evil_hits": 0,
                "tool": "Invoke-WMIExec",
                "host": "WS-01",
            },
        )
        self.assertEqual(sheet.get("auth_hits"), 2)
        self.assertEqual(sheet.get("persistence_hits"), 1)
        self.assertFalse(sheet.get("live_use_found"))
        summary = build_mdr_case_summary(
            [lead],
            pivot_facts={
                "live_use_found": False,
                "pivot_coverage": True,
                "auth_hits": 2,
                "persistence_hits": 1,
                "encoded_evil_hits": 0,
                "tool": "Invoke-WMIExec",
                "host": "WS-01",
            },
        )
        self.assertIn("WS-01", summary)
        self.assertNotIn("Hunt for live Invoke WMIExec usage", summary)
        self.assertNotIn("Assessment:", summary)

    def test_build_pivot_search_args_four_families(self):
        args = build_pivot_search_args("WS-01", "Invoke-WMIExec")
        self.assertEqual(len(args), 4)
        families = [k.split(":")[0] for k, _ in args]
        self.assertEqual(families, ["live_use", "encoded_evil", "auth", "persistence"])
        for _key, body in args:
            self.assertEqual(body["indices"], ["evtx"])
            must = body["query"]["bool"]["must"]
            self.assertTrue(any("metadata.event_code" in str(m) for m in must))
        encoded_body = args[1][1]
        self.assertIn("EncodedCommand", str(encoded_body))

    def test_hit_shows_live_use_vs_help_sample(self):
        live_hit = {
            "search_blob": (
                "function Invoke-WMIExec {}\n"
                "Invoke-WMIExec -Target 10.0.0.11 -Domain contoso "
                "-User alice -Hash 69b1aab8ffedc0de69b1aab8ffedc0de"
            )
        }
        help_hit = {
            "search_blob": (
                "<#\n.EXAMPLE\nInvoke-WMIExec -Target 10.0.0.11 -Domain contoso "
                "-User alice -Hash 69b1aab8ffedc0de69b1aab8ffedc0de\n#>\n"
                "function Invoke-WMIExec { param() }"
            )
        }
        self.assertTrue(hit_shows_live_use(live_hit, "Invoke-WMIExec"))
        self.assertFalse(hit_shows_live_use(help_hit, "Invoke-WMIExec"))

    def test_run_host_pivot_hunt_issues_four_searches(self):
        calls: list[tuple[str, dict]] = []

        def fake_search(name: str, arguments: dict):
            calls.append((name, arguments))
            family_codes = str(arguments)
            hits = []
            if name == "get_document":
                return {
                    "name": name,
                    "status": "ok",
                    "_result_for_model": {
                        "search_blob": (
                            "Invoke-WMIExec -Target 10.0.0.11 -Domain contoso "
                            "-User alice -Hash 69b1aab8ffedc0de69b1aab8ffedc0de"
                        )
                    },
                }
            if "EncodedCommand" in family_codes or "FromBase64String" in family_codes:
                hits = [
                    {
                        "_index": "evtx-v2",
                        "_id": "doc-enc-1",
                        "event_code": "4104",
                        "search_blob": "powershell -EncodedCommand AAAABBBB",
                    }
                ]
            elif "4104" in family_codes and "Invoke-WMIExec" in family_codes:
                hits = [
                    {
                        "_index": "evtx-v2",
                        "_id": "doc-live-1",
                        "event_code": "4104",
                        "search_blob": (
                            "Invoke-WMIExec -Target 10.0.0.11 -Domain contoso "
                            "-User alice -Hash 69b1aab8ffedc0de69b1aab8ffedc0de"
                        ),
                    }
                ]
            elif "4624" in family_codes:
                hits = [
                    {
                        "_index": "evtx-v2",
                        "_id": "doc-auth-1",
                        "event_code": "4624",
                        "search_blob": "Logon Success",
                    }
                ]
            return {
                "name": name,
                "status": "ok",
                "_result_for_model": {"total": len(hits), "hits": hits},
            }

        result = run_host_pivot_hunt(
            hosts_tools=[{"host": "WS-01", "tool": "Invoke-WMIExec"}],
            execute_search=fake_search,
            organization_id=1,
        )
        search_org_calls = [c for c in calls if c[0] == "search_org"]
        self.assertEqual(len(search_org_calls), 4)
        self.assertTrue(result.pivot_coverage)
        self.assertTrue(result.live_use_found)
        self.assertGreaterEqual(result.auth_hits, 1)
        self.assertGreaterEqual(result.encoded_evil_hits, 1)
        self.assertTrue(any(r.get("doc_id") == "doc-enc-1" for r in result.encoded_document_refs))
        self.assertTrue(any(c.get("id") == "doc-live-1" for c in result.citations))
        self.assertTrue(
            any(i.get("ioc_type") == "ip" and i.get("value") == "10.0.0.11" for i in result.iocs)
        )
        self.assertTrue(
            all(isinstance(i.get("citations"), list) and i["citations"] for i in result.iocs)
        )

    def test_root_finish_gate_drops_leads_alone(self):
        self.assertFalse(
            root_triage_can_finish(
                evidence_pass_done=False,
                tokens_exhausted=False,
                job_kind=InvestigationTriageJob.KIND_TRIAGE,
                proposed_lead_ids=["lead_1"],
            )
        )
        self.assertTrue(
            root_triage_can_finish(
                evidence_pass_done=True,
                tokens_exhausted=False,
                job_kind=InvestigationTriageJob.KIND_TRIAGE,
                proposed_lead_ids=["lead_1"],
            )
        )
        self.assertTrue(
            root_triage_can_finish(
                evidence_pass_done=False,
                tokens_exhausted=False,
                job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
                proposed_lead_ids=["lead_1"],
            )
        )

    def test_mdr_live_use_wording(self):
        lead = type(
            "L",
            (),
            {
                "title": "Invoke-WMIExec tooling on WS-01",
                "summary": "Observed: tooling via VirusTotal.",
            },
        )()
        sheet = build_case_fact_sheet(
            [lead],
            pivot_facts={
                "live_use_found": True,
                "targets": ["10.0.0.11"],
                "users": ["contoso\\alice"],
                "tool": "Invoke-WMIExec",
                "host": "WS-01",
                "auth_hits": 2,
                "persistence_hits": 0,
            },
        )
        self.assertTrue(sheet.get("live_use_found"))
        self.assertIn("10.0.0.11", sheet.get("targets_lateral") or [])
        self.assertIn("contoso\\alice", sheet.get("accounts") or [])
        self.assertIn("Invoke", str(sheet.get("tool_prose") or sheet.get("tool") or ""))


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class HostPivotHuntPackagingTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("pivot_pack_user", self.org)
        self.job = InvestigationTriageJob.objects.create(
            id="job_pivot_1",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_TRIAGE,
            idempotency_key="idem-pivot-1",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )

    def test_package_attaches_pivot_citations_and_live_summary(self):
        lead = InvestigationLead.objects.create(
            id="lead_pivot_1",
            organization=self.org,
            title="Invoke-WMIExec tooling on WS-01",
            summary="PowerShell 4104 matched Invoke-WMIExec.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user,
            severity_hint="high",
            citations=[
                {
                    "type": "document",
                    "id": "doc-tooling-1",
                    "index": "evtx-v2",
                    "label": "EVTX 4104 on WS-01",
                    "organization_id": self.org.id,
                }
            ],
        )
        self.job.proposed_lead_ids = [lead.id]
        self.job.save(update_fields=["proposed_lead_ids"])

        pivot = PivotHuntResult(
            pivot_coverage=True,
            hosts=["WS-01"],
            tools=["Invoke-WMIExec"],
            live_use_found=True,
            live_use_hits=1,
            auth_hits=1,
            persistence_hits=0,
            citations=[
                {
                    "type": "document",
                    "id": "doc-live-1",
                    "index": "evtx-v2",
                    "label": "EVTX 4104 live Invoke-WMIExec on WS-01",
                    "organization_id": self.org.id,
                }
            ],
            iocs=[
                {
                    "ioc_type": "ip",
                    "value": "10.0.0.11",
                    "organization_id": self.org.id,
                    "citations": [
                        {
                            "type": "document",
                            "id": "doc-live-1",
                            "index": "evtx-v2",
                            "label": "live use",
                            "organization_id": self.org.id,
                        }
                    ],
                },
                {
                    "ioc_type": "username",
                    "value": "contoso\\alice",
                    "organization_id": self.org.id,
                    "citations": [
                        {
                            "type": "document",
                            "id": "doc-live-1",
                            "index": "evtx-v2",
                            "label": "live use",
                            "organization_id": self.org.id,
                        }
                    ],
                },
            ],
        )

        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            cases_enabled=True,
            leads_enabled=True,
            triage_job_id=self.job.id,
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
        )
        self.assertTrue(pack.get("created"))
        case = InvestigationCase.objects.get(id=pack["case_id"])
        # SQLite tests disable case-summary LLM → minimal stub (not rich template).
        self.assertIn("Invoke WMIExec", case.summary)
        self.assertNotIn("Assessment:", case.summary)
        self.assertNotIn("consistent with", case.summary.lower())
        cit_ids = {str(c.get("id")) for c in (case.evidence_citations or []) if isinstance(c, dict)}
        self.assertIn("doc-live-1", cit_ids)
        ioc_vals = {str(i.get("value")) for i in (case.iocs or []) if isinstance(i, dict)}
        self.assertIn("10.0.0.11", ioc_vals)
