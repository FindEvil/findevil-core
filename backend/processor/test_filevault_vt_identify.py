"""FileVault ScriptBlock lookup + VT identify-before-decode seed path."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils import timezone

from enterprise.investigation_assistant.malware_packaging import (
    human_tooling_label,
    package_known_tooling_from_vt,
)
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from enterprise.investigation_assistant.triage_orchestrator import (
    _seed_identify_script_via_filevault_vt,
)
from processor.integration_crypto import encrypt_secret
from processor.models import (
    FileVaultFile,
    InvestigationTriageJob,
    Organization,
    OrganizationVirusTotalIntegration,
    System,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_MALWARE_ANALYSIS_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class FileVaultScriptBlockLookupTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
            investigation_malware_analysis_enabled=True,
        )
        self.user = make_tenant("fv_sb_user", self.org)
        self.system = System.objects.create(
            organization=self.org, name="ws-01", hostname="ws-01.contoso.com"
        )
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            cases_enabled=True,
        )

    def test_lookup_by_script_block_id(self):
        FileVaultFile.objects.create(
            system=self.system,
            filename="Invoke-WMIExec.ps1",
            size=100,
            hash_md5="a" * 32,
            hash_sha256="c" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-uid-contoso-1"},
        )
        result = execute_tool(
            "lookup_filevault_by_script_block",
            {"script_block_id": "sb-uid-contoso-1"},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["files"][0]["hash_sha256"], "c" * 64)

    def test_org_isolation(self):
        other = Organization.objects.create(name="Org Fabrikam", folder_path="fabrikam")
        other_sys = System.objects.create(organization=other, name="ws-02", hostname="ws-02")
        FileVaultFile.objects.create(
            system=other_sys,
            filename="x.ps1",
            size=10,
            hash_md5="b" * 32,
            hash_sha256="d" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-other"},
        )
        result = execute_tool(
            "lookup_filevault_by_script_block",
            {"script_block_id": "sb-other"},
            self.ctx,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "not_found")

    def test_lookup_ignores_failed_script_block_rows(self):
        FileVaultFile.objects.create(
            system=self.system,
            filename="failed.ps1",
            size=10,
            hash_md5="f" * 32,
            hash_sha256="f" * 64,
            source="4104",
            status=FileVaultFile.STATUS_FAILED,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-failed-only"},
        )
        result = execute_tool(
            "lookup_filevault_by_script_block",
            {"script_block_id": "sb-failed-only"},
            self.ctx,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "not_found")

    def test_lookup_prefers_available_over_failed_alias(self):
        FileVaultFile.objects.create(
            system=self.system,
            filename="failed.ps1",
            size=10,
            hash_md5="f" * 32,
            hash_sha256="f" * 64,
            source="4104",
            status=FileVaultFile.STATUS_FAILED,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-dup"},
        )
        FileVaultFile.objects.create(
            system=self.system,
            filename="Invoke-WMIExec.ps1",
            size=100,
            hash_md5="a" * 32,
            hash_sha256="c" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-dup"},
        )
        result = execute_tool(
            "lookup_filevault_by_script_block",
            {"script_block_id": "sb-dup"},
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["files"][0]["status"], FileVaultFile.STATUS_AVAILABLE)


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_MALWARE_ANALYSIS_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class SeedIdentifyBeforeDecodeTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
            investigation_malware_analysis_enabled=True,
        )
        self.user = make_tenant("seed_vt_user", self.org)
        self.system = System.objects.create(
            organization=self.org, name="ws-01", hostname="ws-01.contoso.com"
        )
        FileVaultFile.objects.create(
            system=self.system,
            filename="Invoke-WMIExec.ps1",
            size=100,
            hash_md5="a" * 32,
            hash_sha256="e" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-wmiexec-1"},
        )
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=encrypt_secret("test-vt-key"),
        )
        self.job = InvestigationTriageJob.objects.create(
            id="job_seed_vt_1",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
            idempotency_key="idem-seed-vt-1",
            playbook_id="platform-malware-stager-hunt",
            playbook_version="1.1.0",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
            context={
                "script_block_ids": ["sb-wmiexec-1"],
                "handoff_document_refs": [{"index": "evtx-v2", "doc_id": "doc-4104-1"}],
            },
        )
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            cases_enabled=True,
            triage_job_id=self.job.id,
        )

    @patch(
        "processor.virustotal_client.lookup_file_hash",
        return_value={
            "found": True,
            "sha256": "e" * 64,
            "meaningful_name": "Invoke-WMIExec.ps1",
            "names": ["Invoke-WMIExec.ps1"],
            "detection_ratio": "10/70",
            "malicious": 10,
            "permalink": "https://www.virustotal.com/gui/file/" + ("e" * 64),
        },
    )
    def test_vt_known_tooling_short_circuits_decode(self, _mock_vt):
        allowed = frozenset(
            {
                "lookup_filevault_by_script_block",
                "lookup_virustotal_hash",
                "decode_base64_blob",
                "propose_lead",
                "list_investigation_cases",
                "add_investigation_case_members",
                "append_investigation_case_history",
                "link_investigation_case_triage_job",
                "link_investigation_case_lead",
            }
        )
        proposed: list[str] = []
        summaries: list[dict] = []
        hit, _case_packaged = _seed_identify_script_via_filevault_vt(
            self.job,
            self.ctx,
            summaries,
            allowed_tools=allowed,
            proposed_lead_ids=proposed,
        )
        self.assertTrue(hit)
        self.assertTrue(proposed)
        self.job.refresh_from_db()
        self.assertTrue((self.job.context or {}).get("skip_incidental_decode"))
        names = [s.get("name") for s in summaries]
        self.assertIn("lookup_filevault_by_script_block", names)
        self.assertIn("lookup_virustotal_hash", names)

    @patch(
        "processor.virustotal_client.lookup_file_hash",
        return_value={
            "found": True,
            "sha256": "e" * 64,
            "meaningful_name": "unknown-sample.bin",
            "names": [],
            "malicious": 0,
        },
    )
    def test_filevault_match_skips_decode_even_without_known_vt_name(self, _mock_vt):
        """Vaulted full ScriptBlock must not fall through to incidental Base64 peel."""
        allowed = frozenset(
            {
                "lookup_filevault_by_script_block",
                "lookup_virustotal_hash",
                "decode_base64_blob",
                "propose_lead",
                "list_investigation_cases",
                "add_investigation_case_members",
                "append_investigation_case_history",
                "link_investigation_case_triage_job",
                "link_investigation_case_lead",
            }
        )
        proposed: list[str] = []
        summaries: list[dict] = []
        hit, _case_packaged = _seed_identify_script_via_filevault_vt(
            self.job,
            self.ctx,
            summaries,
            allowed_tools=allowed,
            proposed_lead_ids=proposed,
        )
        self.assertTrue(hit)
        self.job.refresh_from_db()
        self.assertTrue((self.job.context or {}).get("skip_incidental_decode"))
        self.assertEqual(proposed, [])
        self.assertEqual((self.job.context or {}).get("script_identify_kind"), "vaulted_script")

    @patch(
        "processor.virustotal_client.lookup_file_hash",
        return_value={
            "found": True,
            "sha256": "f" * 64,
            "meaningful_name": "ScreenConnect.Client.PowerShell.ps1",
            "names": ["ScreenConnect.Client.PowerShell.ps1"],
            "malicious": 12,
            "detection_ratio": "12/70",
            "permalink": "https://www.virustotal.com/gui/file/" + ("f" * 64),
        },
    )
    def test_commercial_rmm_filevault_match_does_not_package_campaign_lead(self, _mock_vt):
        """RMM 4104 scripts get a context-review lead, not a campaign case."""
        FileVaultFile.objects.filter(system=self.system).delete()
        FileVaultFile.objects.create(
            system=self.system,
            filename="ScreenConnect.Client.PowerShell.ps1",
            size=100,
            hash_md5="c" * 32,
            hash_sha256="f" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-rmm-1"},
        )
        job = InvestigationTriageJob.objects.create(
            id="job_seed_rmm_1",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
            idempotency_key="idem-seed-rmm-1",
            playbook_id="platform-malware-stager-hunt",
            playbook_version="1.1.0",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
            context={"script_block_ids": ["sb-rmm-1"]},
        )
        ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            leads_enabled=True,
            cases_enabled=True,
            triage_job_id=job.id,
        )
        allowed = frozenset(
            {
                "lookup_filevault_by_script_block",
                "lookup_virustotal_hash",
                "decode_base64_blob",
                "propose_lead",
                "list_investigation_cases",
                "add_investigation_case_members",
                "append_investigation_case_history",
                "link_investigation_case_triage_job",
                "link_investigation_case_lead",
            }
        )
        proposed: list[str] = []
        summaries: list[dict] = []
        hit, case_packaged = _seed_identify_script_via_filevault_vt(
            job,
            ctx,
            summaries,
            allowed_tools=allowed,
            proposed_lead_ids=proposed,
        )
        self.assertTrue(hit)
        self.assertFalse(case_packaged)
        self.assertEqual(len(proposed), 1)
        job.refresh_from_db()
        self.assertTrue((job.context or {}).get("skip_incidental_decode"))
        self.assertEqual((job.context or {}).get("script_identify_kind"), "commercial_rmm")
        from processor.models import InvestigationLead

        lead = InvestigationLead.objects.get(id=proposed[0])
        self.assertEqual(lead.status, InvestigationLead.STATUS_PROPOSED)
        self.assertIn("review install context", lead.title.lower())
        self.assertEqual((lead.search_pivot or {}).get("query"), "rmm_context_review")

    @override_settings(CELERY_TASK_ALWAYS_EAGER=True, CELERY_TASK_EAGER_PROPAGATES=True)
    @patch("enterprise.investigation_assistant.triage_orchestrator.ChatCompletionsProvider")
    @patch(
        "enterprise.investigation_assistant.flags.probe_inference_available",
        return_value=(True, "qwen2.5"),
    )
    @patch(
        "processor.virustotal_client.lookup_file_hash",
        return_value={
            "found": True,
            "sha256": "a" * 64,
            "meaningful_name": "",
            "names": [],
            "malicious": 12,
        },
    )
    def test_uuid_filevault_decode_report_is_not_a_campaign_hunt(self, _mock_vt, _inf, _mock_prov):
        """User-visible decode report: no campaign leads, no hunt-index gaps, no 'known tooling'."""
        from enterprise.investigation_assistant.flags import (
            default_triage_progress,
            empty_triage_usage,
            triage_job_budget_defaults,
        )
        from enterprise.investigation_assistant.triage_orchestrator import run_triage_job

        FileVaultFile.objects.filter(system=self.system).delete()
        FileVaultFile.objects.create(
            system=self.system,
            filename="52a7c063-4f67-4775-8f03-a09fc39eeb3c.ps1.dontrun",
            size=100,
            hash_md5="d" * 32,
            hash_sha256="a" * 64,
            source="4104",
            status=FileVaultFile.STATUS_AVAILABLE,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-uuid-1"},
        )
        parent = InvestigationTriageJob.objects.create(
            id="job_parent_uuid_decode",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_COMPLETED,
            job_kind=InvestigationTriageJob.KIND_TRIAGE,
            idempotency_key="idem-parent-uuid-decode",
            budgets={},
            usage={},
            progress={},
            proposed_lead_ids=[],
        )
        child = InvestigationTriageJob.objects.create(
            id="job_child_uuid_decode",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_QUEUED,
            job_kind=InvestigationTriageJob.KIND_MALWARE_DECODE,
            parent_job=parent,
            playbook_id="platform-malware-stager-hunt",
            playbook_version="1.1.0",
            idempotency_key="idem-child-uuid-decode",
            budgets=triage_job_budget_defaults(),
            usage=empty_triage_usage(),
            progress=default_triage_progress(),
            proposed_lead_ids=[],
            context={
                "parent_job_id": parent.id,
                "script_block_ids": ["sb-uuid-1"],
            },
        )
        status = run_triage_job(child.id, self.org.id)
        self.assertEqual(status, InvestigationTriageJob.STATUS_COMPLETED)
        child.refresh_from_db()
        self.assertFalse(child.proposed_lead_ids)
        summary = str((child.report or {}).get("summary") or "").lower()
        self.assertNotIn("known tooling", summary)
        gap_text = " ".join(
            g.get("description") or "" for g in (child.report or {}).get("coverage_gaps") or []
        ).lower()
        self.assertNotIn("applicable index evtx was never searched", gap_text)
        self.assertNotIn("applicable index network was never searched", gap_text)

    def test_failed_filevault_row_does_not_trigger_identify(self):
        FileVaultFile.objects.filter(system=self.system).delete()
        FileVaultFile.objects.create(
            system=self.system,
            filename="Invoke-WMIExec.ps1",
            size=100,
            hash_md5="a" * 32,
            hash_sha256="e" * 64,
            source="4104",
            status=FileVaultFile.STATUS_FAILED,
            collected_at=timezone.now(),
            metadata={"script_block_id": "sb-wmiexec-1"},
        )
        allowed = frozenset(
            {
                "lookup_filevault_by_script_block",
                "lookup_virustotal_hash",
                "decode_base64_blob",
            }
        )
        proposed: list[str] = []
        summaries: list[dict] = []
        hit, _case_packaged = _seed_identify_script_via_filevault_vt(
            self.job,
            self.ctx,
            summaries,
            allowed_tools=allowed,
            proposed_lead_ids=proposed,
        )
        self.assertFalse(hit)
        self.job.refresh_from_db()
        self.assertFalse((self.job.context or {}).get("skip_incidental_decode"))

    def test_package_known_tooling_title(self):
        with patch(
            "enterprise.investigation_assistant.malware_packaging.execute_tool"
        ) as mock_exec:
            from enterprise.investigation_assistant.tools.executors import ToolExecutionResult

            mock_exec.side_effect = [
                ToolExecutionResult(status="ok", payload={"cases": []}),
                ToolExecutionResult(status="ok", payload={"case_id": "case_vt_new"}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={"lead_id": "lead_vt_1"}),
                ToolExecutionResult(status="ok", payload={}),
            ]
            out = package_known_tooling_from_vt(
                ctx=self.ctx,
                vt_report={
                    "found": True,
                    "sha256": "e" * 64,
                    "meaningful_name": "Invoke-WMIExec.ps1",
                    "names": ["Invoke-WMIExec.ps1"],
                    "detection_ratio": "10/70",
                    "permalink": "https://www.virustotal.com/gui/file/ee",
                },
                document_ref={"index": "evtx-v2", "doc_id": "doc-1"},
                filevault_file_id=1,
                script_block_id="sb-1",
                host_name="ws-01.contoso.com",
            )
        self.assertEqual(out.get("lead_id"), "lead_vt_1")
        self.assertEqual(out.get("case_id"), "case_vt_new")
        create = next(
            c for c in mock_exec.call_args_list if c.args[0] == "create_investigation_case"
        )
        self.assertEqual(create.args[1]["iocs"][0]["ioc_type"], "sha256")
        propose = next(c for c in mock_exec.call_args_list if c.args[0] == "propose_lead")
        self.assertIn("Invoke-WMIExec", propose.args[1]["title"])
        self.assertNotIn("Innermost preview", propose.args[1]["summary"])
        self.assertNotRegex(propose.args[1]["title"], r"[0-9a-f]{8}-[0-9a-f]{4}-")

    def test_human_tooling_label_rejects_uuid_filename(self):
        self.assertEqual(
            human_tooling_label(filename="52a7c063-4f67-4775-8f03-a09fc39eeb3c.ps1.dontrun"),
            "PowerShell ScriptBlock tooling",
        )
        self.assertEqual(
            human_tooling_label(
                filename="52a7c063-4f67-4775-8f03-a09fc39eeb3c.ps1.dontrun",
                preview_text="function Invoke-WMIExec { param($Target) }",
            ),
            "Invoke-WMIExec",
        )

    def test_package_known_tooling_creates_case_instead_of_unrelated_open(self):
        with patch(
            "enterprise.investigation_assistant.malware_packaging.execute_tool"
        ) as mock_exec:
            from enterprise.investigation_assistant.tools.executors import ToolExecutionResult

            mock_exec.side_effect = [
                ToolExecutionResult(
                    status="ok",
                    payload={
                        "results": [
                            {
                                "id": "unrelated-phishing",
                                "title": "Phishing on WS-02",
                                "summary": "Unrelated open case for another host",
                                "linked_triage_job_ids": ["other-job"],
                            }
                        ]
                    },
                ),
                ToolExecutionResult(status="ok", payload={"case_id": "malware-case-new"}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={}),
                ToolExecutionResult(status="ok", payload={"lead_id": "lead_vt_2"}),
                ToolExecutionResult(status="ok", payload={}),
            ]
            ctx = ToolContext(
                organization=self.org,
                actor_user_id=self.user.id,
                leads_enabled=True,
                cases_enabled=True,
                triage_job_id="job-malware-decode-1",
            )
            out = package_known_tooling_from_vt(
                ctx=ctx,
                vt_report={
                    "found": True,
                    "sha256": "f" * 64,
                    "meaningful_name": "Invoke-WMIExec.ps1",
                    "names": ["Invoke-WMIExec.ps1"],
                },
                host_name="ws-01.contoso.com",
            )
        self.assertEqual(out.get("case_id"), "malware-case-new")
        create = next(
            c for c in mock_exec.call_args_list if c.args[0] == "create_investigation_case"
        )
        self.assertTrue(create)
        add_calls = [
            c for c in mock_exec.call_args_list if c.args[0] == "add_investigation_case_members"
        ]
        self.assertEqual(len(add_calls), 1)
        self.assertEqual(add_calls[0].args[1]["case_id"], "malware-case-new")
