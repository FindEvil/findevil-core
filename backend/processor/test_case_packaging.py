"""Deterministic Case packaging when triage proposes leads but skips create/append."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_assistant.case_narrative import (
    build_case_fact_sheet,
    build_mdr_case_summary,
    classify_c2_and_lateral_targets,
    defang_ipv4,
    defang_network_ioc,
    defang_network_iocs,
    defang_url,
    sanitize_case_fields,
)
from enterprise.investigation_assistant.case_packaging import (
    _best_case_title,
    _case_summary_from_leads,
    case_packaged_in_tools,
    open_case_is_reusable_for_leads,
    package_triage_leads_into_case,
)
from enterprise.investigation_assistant.tools.executors import ToolContext
from processor.models import (
    InvestigationCase,
    InvestigationLead,
    InvestigationTriageJob,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class CasePackagingTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("case_pack_user", self.org)
        self.job = InvestigationTriageJob.objects.create(
            id="job_pack_1",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_TRIAGE,
            idempotency_key="idem-case-pack-1",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )

    def test_case_packaged_in_tools_detects_create(self):
        self.assertFalse(case_packaged_in_tools([{"name": "propose_lead", "status": "ok"}]))
        self.assertTrue(
            case_packaged_in_tools([{"name": "create_investigation_case", "status": "ok"}])
        )

    def test_defang_network_iocs(self):
        self.assertEqual(defang_ipv4("203.0.113.50"), "203.0.113[.]50")
        self.assertEqual(defang_ipv4("203.0.113[.]50"), "203.0.113[.]50")
        self.assertEqual(
            defang_url("https://203.0.113.50/wpaas/load.php"),
            "hxxps://203.0.113[.]50/wpaas/load.php",
        )
        self.assertEqual(
            defang_url("http://evil.example.com/a"),
            "hxxp://evil.example[.]com/a",
        )
        self.assertEqual(defang_network_ioc("evil.example.com"), "evil.example[.]com")
        self.assertEqual(defang_network_ioc(r"contoso\alice"), r"contoso\alice")

    def test_mdr_prefers_real_host_over_stager_path_and_filters_noise_urls(self):
        from enterprise.investigation_assistant.case_narrative import best_case_title

        tool_lead = InvestigationLead(
            title="Invoke-WMIExec tooling on load.php",
            summary=(
                "Observed: PowerShell ScriptBlock matched VirusTotal as "
                "Invoke-WMIExec (VirusTotal detection 28/63). "
                "https://www.virustotal.com/gui/file/"
                "1b18296be20be364ac59aebf2f72c4e61314a786d42f90d458528eb2661a57dd/detection"
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        stager_lead = InvestigationLead(
            title="EVTX encoded/stager ScriptBlock on load.php",
            summary=(
                "Encoded PowerShell on WS-01.contoso.com. "
                "C2: https://203.0.113.50/wpaas/load.php "
                "template https://$($h)/wpaas/load.php/"
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-2",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        title = best_case_title([tool_lead, stager_lead])
        self.assertIn("WS-01", title)
        self.assertNotIn("load.php", title)
        sheet = build_case_fact_sheet([tool_lead, stager_lead])
        self.assertIn("WS-01", str(sheet.get("host") or ""))
        self.assertTrue(
            any("203.0.113" in str(x) for x in (sheet.get("c2") or [])),
            sheet.get("c2"),
        )
        self.assertEqual(
            sheet.get("vt_sha256"),
            "1b18296be20be364ac59aebf2f72c4e61314a786d42f90d458528eb2661a57dd",
        )
        summary = build_mdr_case_summary([tool_lead, stager_lead])
        self.assertIn("WS-01", summary)
        self.assertNotIn("Assessment:", summary)
        self.assertNotIn("virustotal.com", summary.lower())
        self.assertNotIn("$($h)", summary)

    def test_mdr_summary_for_stager_strips_preview_and_includes_c2(self):
        lead = InvestigationLead(
            title="Multi-layer PowerShell stager (Gzip/Base64) with C2",
            summary=(
                "Observed: Encoded PowerShell decoded (2 nested decode layer(s)). "
                "C2 indicators: URLs=https://203.0.113.10/wpaas/load.php. "
                "Next: hunt related 4104.\n"
                "Innermost preview (truncated):\n"
                "[System.Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}\n"
                '$df=@("")\n'
            ),
        )
        sheet = build_case_fact_sheet([lead])
        self.assertTrue(
            any("203.0.113" in str(x) for x in (sheet.get("c2") or [])),
            sheet,
        )
        summary = _case_summary_from_leads(
            [lead],
            assistant_summary="Seeded decode produced actionable preview(s); layers=2",
        )
        self.assertNotIn("Innermost preview", summary)
        self.assertNotIn("ServerCertificateValidationCallback", summary)
        self.assertNotIn("Seeded decode produced actionable", summary)
        self.assertNotIn("Assessment:", summary)
        self.assertNotIn("Recommended next steps:", summary)

    def test_mdr_summary_synthesizes_tooling_stager_and_account(self):
        from enterprise.investigation_assistant.case_narrative import best_case_title

        tool_lead = InvestigationLead(
            title="Invoke-WMIExec tooling on www.virustotal.com",
            summary=(
                "Observed: PowerShell ScriptBlock on WS-01 matched VirusTotal as "
                "Invoke-WMIExec (VirusTotal detection 28/63). "
                "https://www.virustotal.com/gui/file/"
                "1b18296be20be364ac59aebf2f72c4e61314a786d42f90d458528eb2661a57dd/detection "
                "Invoke-WMIExec -Target 10.0.0.55 -Domain contoso "
                "-Username Administrator -Hash aabbccddeeff00112233445566778899"
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        stager_lead = InvestigationLead(
            title="PowerShell implant/stager with C2 (decoded EncodedCommand)",
            summary=(
                "Encoded PowerShell decoded to an implant/stager on WS-01. "
                "C2 indicators: IP=203.0.113.50 URLs=https://203.0.113.50/a/load.php. "
                "Account contoso\\Administrator observed in related evidence."
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-2",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        title = best_case_title([tool_lead, stager_lead])
        self.assertIn("implant", title.lower())
        self.assertIn("WS-01", title)
        self.assertNotIn("virustotal", title.lower())
        self.assertNotIn("203.0.113", title)
        self.assertNotIn("10.0.0", title)
        pivot = {
            "live_use_found": True,
            "pivot_coverage": True,
            "tool": "Invoke-WMIExec",
            "host": "WS-01",
            "targets": ["10.0.0.55"],
            "users": ["contoso\\Administrator"],
            "ntlm_hashes": ["aabbccddeeff00112233445566778899"],
            "has_pass_the_hash": True,
            "auth_hits": 1,
            "encoded_evil_hits": 2,
        }
        members = {
            "identity_labels": ["contoso\\Administrator"],
            "ioc_ips": ["203.0.113.50"],
            "ioc_urls": ["https://203.0.113.50/a/load.php"],
        }
        sheet = build_case_fact_sheet(
            [tool_lead, stager_lead], pivot_facts=pivot, member_facts=members
        )
        self.assertEqual(sheet.get("host"), "WS-01")
        self.assertTrue(sheet.get("has_pass_the_hash"))
        self.assertIn("10.0.0.55", sheet.get("targets_lateral") or [])
        # Internal WMI target must not be listed as C2 on the fact sheet.
        self.assertFalse(any("10.0.0.55" in str(x) for x in (sheet.get("c2") or [])))
        self.assertTrue(any("203.0.113" in str(x) for x in (sheet.get("c2") or [])))
        self.assertIn("Administrator", " ".join(sheet.get("identity_labels") or []))

    def test_case_title_never_uses_public_c2_ip_as_host(self):
        from enterprise.investigation_assistant.case_narrative import best_case_title

        lead = InvestigationLead(
            title="PowerShell implant/stager with C2 (decoded EncodedCommand)",
            summary=(
                "Implant C2 IP=203.0.113.50 URLs=https://203.0.113.50/a. "
                "Invoke-WMIExec tooling also present."
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        title = best_case_title([lead])
        self.assertIn("WS-01", title)
        self.assertNotIn("203.0.113.50", title)
        self.assertNotIn("203.0.113[.]50", title)

    def test_case_title_allows_internal_ip_host_defanged(self):
        from enterprise.investigation_assistant.case_narrative import best_case_title

        lead = InvestigationLead(
            title="Invoke-WMIExec tooling on 10.0.0.55",
            summary="Live Invoke-WMIExec toward 10.0.0.55 as contoso\\alice.",
            citations=[
                {
                    "type": "document",
                    "id": "doc-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · 10.0.0.55",
                    "organization_id": 1,
                }
            ],
        )
        title = best_case_title([lead])
        self.assertIn("10.0.0[.]55", title)
        self.assertNotIn("10.0.0.55", title)

    def test_internal_ips_are_lateral_not_c2_and_urls_dedupe(self):
        """10/8 targets are WMI destinations; bare same-host C2 URLs add no value."""
        c2, lateral = classify_c2_and_lateral_targets(
            ips=defang_network_iocs(["203.0.113.50", "10.10.10.11"]),
            urls=defang_network_iocs(["https://203.0.113.50"]),
            targets=[],
        )
        self.assertEqual(c2, ["203.0.113[.]50"])
        self.assertEqual(lateral, ["10.10.10[.]11"])

        # Meaningful path keeps the URL and drops the duplicate bare IP.
        c22, _ = classify_c2_and_lateral_targets(
            ips=defang_network_iocs(["203.0.113.50"]),
            urls=defang_network_iocs(["https://203.0.113.50/a/load.php"]),
            targets=[],
        )
        self.assertEqual(c22, ["hxxps://203.0.113[.]50/a/load.php"])

    def test_mdr_fact_sheet_includes_linked_admin_without_hash(self):
        """Identity-attached Administrator remains on the FACT_SHEET for the LLM."""
        tool_lead = InvestigationLead(
            title="Invoke-WMIExec tooling on WS-01",
            summary=(
                "Observed: PowerShell ScriptBlock on WS-01 matched VirusTotal as "
                "Invoke-WMIExec (VirusTotal detection 28/63)."
            ),
            citations=[
                {
                    "type": "document",
                    "id": "doc-1",
                    "index": "evtx-v2",
                    "label": "Event 4104 · WS-01.contoso.com",
                    "organization_id": 1,
                }
            ],
        )
        stager_lead = InvestigationLead(
            title="PowerShell implant/stager with C2 (decoded EncodedCommand)",
            summary=(
                "Encoded PowerShell decoded to an implant/stager. "
                "C2 indicators: IP=203.0.113.50 URLs=https://203.0.113.50/a/load.php."
            ),
        )
        sheet = build_case_fact_sheet(
            [tool_lead, stager_lead],
            pivot_facts={
                "live_use_found": False,
                "pivot_coverage": True,
                "tool": "Invoke-WMIExec",
                "host": "WS-01",
                "encoded_evil_hits": 1,
            },
            member_facts={
                "identity_labels": ["Administrator"],
                "ioc_ips": ["203.0.113.50"],
                "ioc_urls": ["https://203.0.113.50/a/load.php"],
            },
        )
        self.assertIn("Administrator", sheet.get("identity_labels") or [])
        self.assertTrue(sheet.get("has_implant"))

    def test_case_title_prefers_tooling_over_uuid_scriptblock(self):
        uuid_lead = InvestigationLead(
            title="52a7c063-4f67-4775-8f03-a09fc39eeb3c ScriptBlock on WS-01",
            summary="Observed: vaulted ScriptBlock.",
        )
        tool_lead = InvestigationLead(
            title="Invoke-WMIExec tooling on WS-01",
            summary=(
                "Observed: PowerShell ScriptBlock on WS-01 matched VirusTotal as "
                "Invoke-WMIExec (VirusTotal detection 28/63).\n"
                "Technique: Offensive tooling present (Event ID 4104).\n"
                "Next: Hunt live use on WS-01."
            ),
        )
        self.assertEqual(_best_case_title([uuid_lead, tool_lead]), tool_lead.title)
        sheet = build_case_fact_sheet([uuid_lead, tool_lead])
        self.assertEqual(sheet.get("host"), "WS-01")
        self.assertIn("Invoke-WMIExec", str(sheet.get("tool") or ""))
        self.assertEqual(sheet.get("vt_ratio"), "28/63")
        summary = build_mdr_case_summary([uuid_lead, tool_lead])
        self.assertIn("WS-01", summary)
        self.assertNotIn("Assessment:", summary)
        self.assertNotIn("Let's fetch", summary)
        self.assertNotIn("52a7c063-4f67-4775-8f03-a09fc39eeb3c", summary)
        self.assertNotIn("• ", summary)
        self.assertNotIn("TOOLING PRESENT", summary)

    def test_case_title_prefers_ransom_ttps_over_run_key_tooling(self):
        run_lead = InvestigationLead(
            title="Run-key persistence on WS-01",
            summary="HKCU Run key under Program Files Adobe Creative Cloud.",
        )
        note_lead = InvestigationLead(
            title="Ransom-note-like file activity on WS-01",
            summary=r"C:\Windows\SystemTemp\decrypt.txt created on WS-01.",
        )
        title = _best_case_title([run_lead, note_lead])
        self.assertIn("ransom", title.lower())
        self.assertNotIn("Run-key", title)

    def test_sanitize_rewrites_scratchpad_and_doc_ids(self):
        title, summary = sanitize_case_fields(
            "Invoke-WMIExec tooling on WS-01",
            (
                "The EVTX event with ID "
                "`f6f5d9395eb52455fa42f303ad4a5b0b36f705d94ca5717be60e5e4a75394da4` "
                "contains a PowerShell ScriptBlockText that includes Invoke-WMIExec. "
                "### What happen\n"
                "• Invoke-WMIExec tooling on WS-01 — Observed: ..."
            ),
        )
        self.assertEqual(title, "Invoke-WMIExec tooling on WS-01")
        self.assertIn("WS-01", summary)
        self.assertNotIn("Assessment:", summary)
        self.assertNotIn(
            "f6f5d9395eb52455fa42f303ad4a5b0b36f705d94ca5717be60e5e4a75394da4", summary
        )
        self.assertNotIn("What happen", summary)
        self.assertNotIn("• ", summary)

    def test_auto_creates_case_and_links_leads(self):
        lead = InvestigationLead.objects.create(
            id="lead_pack_1",
            organization=self.org,
            title="Lateral movement on WS-01",
            summary="wmiexec toward 203.0.113.10 as contoso\\alice",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user,
            severity_hint="high",
            citations=[
                {
                    "type": "document",
                    "id": "doc-evtx-1",
                    "index": "evtx-v2",
                    "label": "EVTX 4104 on WS-01",
                    "organization_id": self.org.id,
                }
            ],
        )
        self.job.proposed_lead_ids = [lead.id]
        self.job.save(update_fields=["proposed_lead_ids"])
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
                    "_result_for_model": {"lead_id": lead.id, "title": lead.title},
                }
            ],
            assistant_summary="Found lateral movement; packaged as lead.",
        )
        self.assertIsNotNone(pack.get("case_id"))
        self.assertTrue(pack.get("created"))
        case = InvestigationCase.objects.get(id=pack["case_id"])
        self.assertEqual(case.organization_id, self.org.id)
        self.assertEqual(case.status, InvestigationCase.STATUS_OPEN)
        self.assertIn(lead.id, case.linked_lead_ids or [])
        self.assertTrue(case.evidence_citations)
        self.assertTrue(case.summary)
        self.assertNotIn("Assessment:", case.summary)
        self.assertNotIn("Found lateral movement; packaged as lead.", case.summary)

    def test_skips_when_already_packaged(self):
        lead = InvestigationLead.objects.create(
            id="lead_pack_2",
            organization=self.org,
            title="Already packaged",
            summary="Should not create another case.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user,
        )
        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            cases_enabled=True,
            triage_job_id="job_pack_2",
        )
        pack = package_triage_leads_into_case(
            ctx=ctx,
            proposed_lead_ids=[lead.id],
            tool_summaries=[
                {"name": "create_investigation_case", "status": "ok"},
            ],
        )
        self.assertEqual(pack.get("skipped"), "already_packaged")
        self.assertEqual(InvestigationCase.objects.filter(organization=self.org).count(), 0)

    def test_does_not_reuse_stub_test_case(self):
        """Blind append into a human stub titled 'test' muddies investigations."""
        stub = InvestigationCase.objects.create(
            id="ic_stub_test",
            organization=self.org,
            title="test",
            summary="test",
            status=InvestigationCase.STATUS_OPEN,
            severity=InvestigationCase.SEVERITY_LOW,
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=self.user,
        )
        lead = InvestigationLead.objects.create(
            id="lead_pack_3",
            organization=self.org,
            title="Invoke-WMIExec tooling on WS-01",
            summary="PowerShell 4104 loaded pass-the-hash WMI helpers.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user,
            severity_hint="high",
        )
        self.job.proposed_lead_ids = [lead.id]
        self.job.save(update_fields=["proposed_lead_ids"])
        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            cases_enabled=True,
            leads_enabled=True,
            triage_job_id=self.job.id,
        )
        self.assertFalse(
            open_case_is_reusable_for_leads(
                {
                    "id": stub.id,
                    "title": stub.title,
                    "summary": stub.summary,
                    "linked_lead_ids": [],
                },
                lead_ids={lead.id},
                lead_text=f"{lead.title} {lead.summary}",
            )
        )
        pack = package_triage_leads_into_case(
            ctx=ctx,
            proposed_lead_ids=[lead.id],
            tool_summaries=[
                {
                    "name": "propose_lead",
                    "status": "ok",
                    "_result_for_model": {"lead_id": lead.id, "title": lead.title},
                }
            ],
        )
        self.assertTrue(pack.get("created"))
        self.assertNotEqual(pack.get("case_id"), stub.id)
        self.assertEqual(InvestigationCase.objects.filter(organization=self.org).count(), 2)
        case = InvestigationCase.objects.get(id=pack["case_id"])
        self.assertEqual(case.title, "Invoke-WMIExec tooling on WS-01")
        self.assertTrue(case.summary)
        self.assertNotIn("Recommended next steps:", case.summary)
        self.assertNotIn("Assessment:", case.summary)
