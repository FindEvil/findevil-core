"""Phase 4 Investigation Cases: REST, agent tools, merge, tenant isolation, retention."""

from __future__ import annotations

from datetime import timedelta

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from enterprise.investigation_assistant.retention import purge_older_than
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import (
    InvestigationCase,
    InvestigationCaseHistoryEntry,
    InvestigationCaseMergeProposal,
    InvestigationLead,
    Organization,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(
    INVESTIGATION_AI_GLOBAL_ENABLED=True,
    INVESTIGATION_AI_API_KEY="test-key",
)
class InvestigationCasesApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org A", folder_path="Org_A", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org B", folder_path="Org_B", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("case_user_a", self.org_a)
        self.user_b = make_tenant("case_user_b", self.org_b)
        self.client = APIClient()

    def _auth(self, user: User):
        self.client.force_authenticate(user=user)

    def _cases(self, org_id: int) -> str:
        return f"/api/organizations/{org_id}/investigation-cases"

    def _citation(self, org_id: int):
        return {
            "type": "finding",
            "id": "find_1",
            "organization_id": org_id,
            "label": "Suspicious PowerShell on WS-01",
        }

    def test_ac_p4_004_cross_org_denied(self):
        """AC-P4-004: Org A cannot read/write Org B cases."""
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Credential theft on WS-01",
                "summary": "Suspected credential theft involving alice on WS-01.",
                "severity": "high",
            },
            format="json",
        )
        self.assertEqual(create.status_code, 201)
        case_id = create.json()["id"]

        self._auth(self.user_b)
        resp = self.client.get(f"{self._cases(self.org_a.id)}/{case_id}/")
        self.assertIn(resp.status_code, (403, 404))
        resp2 = self.client.get(f"{self._cases(self.org_b.id)}/{case_id}/")
        self.assertEqual(resp2.status_code, 404)

    def test_ac_p4_005_agent_create_case(self):
        """AC-P4-005: create_investigation_case → open / ai_created."""
        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            cases_enabled=True,
        )
        result = execute_tool(
            "create_investigation_case",
            {
                "title": "Lateral movement theme",
                "summary": "High confidence lateral movement on WS-01 involving alice.",
                "severity": "high",
                "evidence_citations": [self._citation(self.org_a.id)],
            },
            ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["status"], "open")
        self.assertEqual(result.payload["source"], "ai_created")
        case = InvestigationCase.objects.get(id=result.payload["case_id"])
        self.assertEqual(case.organization_id, self.org_a.id)

    def test_ac_p4_006_ioc_requires_citation(self):
        """AC-P4-006: IOC without citation → validation error."""
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "IOC case",
                "summary": "Testing IOC citation requirement for contoso.",
                "severity": "medium",
            },
            format="json",
        )
        case_id = create.json()["id"]
        resp = self.client.post(
            f"{self._cases(self.org_a.id)}/{case_id}/iocs/",
            {
                "iocs": [
                    {
                        "ioc_type": "hostname",
                        "value": "WS-01",
                        "citations": [],
                    }
                ]
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(InvestigationCase.objects.get(id=case_id).iocs, [])

    def test_ac_p4_007_history_sequence(self):
        """AC-P4-007: history ordered by sequence with summary + optional trace pointer."""
        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            cases_enabled=True,
            conversation_id=None,
        )
        created = execute_tool(
            "create_investigation_case",
            {
                "title": "History case",
                "summary": "Track history entries for WS-01 investigation.",
                "severity": "medium",
            },
            ctx,
        )
        case_id = created.payload["case_id"]
        for i, et in enumerate(["hypothesis", "pivot", "conclusion"]):
            r = execute_tool(
                "append_investigation_case_history",
                {
                    "case_id": case_id,
                    "entry_type": et,
                    "summary": f"Step {i + 1} summary for alice@contoso",
                    "trace_pointer": {
                        "source": "conversation_trace",
                        "event_index": i,
                    },
                },
                ctx,
            )
            self.assertEqual(r.status, "ok")
            self.assertEqual(r.payload["sequence"], i + 1)
            self.assertIn("summary", r.payload)
            self.assertIsNotNone(r.payload.get("trace_pointer"))

        entries = list(
            InvestigationCaseHistoryEntry.objects.filter(case_id=case_id).order_by("sequence")
        )
        self.assertEqual([e.sequence for e in entries], [1, 2, 3])

    def test_ac_p4_008_009_merge_propose_then_confirm(self):
        """AC-P4-008/009: propose does not merge; confirm unions members."""
        self._auth(self.user_a)
        cite = self._citation(self.org_a.id)
        c1 = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Survivor case",
                "summary": "Primary case for contoso breach.",
                "severity": "high",
                "iocs": [
                    {
                        "ioc_type": "hostname",
                        "value": "WS-01",
                        "citations": [cite],
                    }
                ],
            },
            format="json",
        ).json()
        c2 = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Merge candidate",
                "summary": "Related activity on WS-01.",
                "severity": "medium",
                "iocs": [
                    {
                        "ioc_type": "ip",
                        "value": "10.0.0.50",
                        "citations": [cite],
                    }
                ],
            },
            format="json",
        ).json()

        propose = self.client.post(
            f"{self._cases(self.org_a.id)}/merge-proposals/",
            {
                "survivor_case_id": c1["id"],
                "merged_case_ids": [c2["id"]],
                "rationale": "Shared host WS-01",
            },
            format="json",
        )
        self.assertEqual(propose.status_code, 201)
        proposal_id = propose.json()["id"]
        self.assertEqual(propose.json()["status"], "proposed")
        self.assertEqual(InvestigationCase.objects.get(id=c2["id"]).status, "open")

        confirm = self.client.post(
            f"{self._cases(self.org_a.id)}/merge-proposals/{proposal_id}/confirm/"
        )
        self.assertEqual(confirm.status_code, 200)
        survivor = confirm.json()["survivor_case"]
        ioc_types = {i["ioc_type"] for i in survivor["iocs"]}
        self.assertIn("hostname", ioc_types)
        self.assertIn("ip", ioc_types)
        merged = InvestigationCase.objects.get(id=c2["id"])
        self.assertEqual(merged.status, "merged")
        self.assertEqual(merged.merged_into_id, c1["id"])
        self.assertTrue(
            InvestigationCaseHistoryEntry.objects.filter(
                case_id=c1["id"], entry_type="merge_note"
            ).exists()
        )

    def test_ac_p4_010_cross_org_merge_forbidden(self):
        """AC-P4-010: cross-org case ids in merge → merge_cross_org_forbidden."""
        self._auth(self.user_a)
        c1 = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Org A case",
                "summary": "Case in org A for alice.",
                "severity": "low",
            },
            format="json",
        ).json()
        # Create case in org B as user B
        self._auth(self.user_b)
        c2 = self.client.post(
            f"{self._cases(self.org_b.id)}/",
            {
                "title": "Org B case",
                "summary": "Case in org B.",
                "severity": "low",
            },
            format="json",
        ).json()
        self._auth(self.user_a)
        resp = self.client.post(
            f"{self._cases(self.org_a.id)}/merge-proposals/",
            {
                "survivor_case_id": c1["id"],
                "merged_case_ids": [c2["id"]],
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["code"], "merge_cross_org_forbidden")

    def test_ac_p4_011_cases_not_in_detection_findings(self):
        """AC-P4-011: cases live in Postgres only (never ES findings indices)."""
        self._auth(self.user_a)
        created = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Not a finding",
                "summary": "Must not appear in detection-findings.",
                "severity": "high",
            },
            format="json",
        )
        self.assertEqual(created.status_code, 201)
        case_id = created.json()["id"]
        self.assertTrue(
            InvestigationCase.objects.filter(id=case_id, organization=self.org_a).exists()
        )
        # Cases API is separate from detection-findings; model has no ES write path.
        self.assertIsNone(getattr(InvestigationCase, "es_index", None))

    def test_ac_p4_012_malware_requires_citation(self):
        """AC-P4-012: malware family without citation rejected."""
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Malware family case",
                "summary": "Attribution must be cited.",
                "severity": "high",
            },
            format="json",
        )
        case_id = create.json()["id"]
        resp = self.client.post(
            f"{self._cases(self.org_a.id)}/{case_id}/malware-families/",
            {"malware_families": [{"family_name": "Emotet", "citations": []}]},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

    def test_ac_p4_013_retention_purge(self):
        """AC-P4-013: cases older than 90 days purged."""
        case = InvestigationCase.objects.create(
            id="ic_old",
            organization=self.org_a,
            title="Old case",
            summary="Stale case for contoso.",
            status=InvestigationCase.STATUS_OPEN,
            severity="low",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=self.user_a,
        )
        InvestigationCase.objects.filter(pk=case.pk).update(
            created_at=timezone.now() - timedelta(days=91)
        )
        InvestigationCaseMergeProposal.objects.create(
            id="icmp_old",
            organization=self.org_a,
            survivor_case_id=case.id,
            merged_case_ids=["ic_other"],
            status=InvestigationCaseMergeProposal.STATUS_PROPOSED,
            proposed_by=InvestigationCaseMergeProposal.PROPOSED_BY_HUMAN,
            proposed_by_user=self.user_a,
        )
        InvestigationCaseMergeProposal.objects.filter(id="icmp_old").update(
            created_at=timezone.now() - timedelta(days=91)
        )
        deleted = purge_older_than(days=90, dry_run=False)
        self.assertGreaterEqual(deleted, 1)
        self.assertFalse(InvestigationCase.objects.filter(id="ic_old").exists())

    def test_ac_p4_014_flag_gating(self):
        """AC-P4-014: flags off → 403 investigation_ai_disabled."""
        self.org_a.investigation_ai_enabled = False
        self.org_a.save(update_fields=["investigation_ai_enabled"])
        self._auth(self.user_a)
        resp = self.client.get(f"{self._cases(self.org_a.id)}/")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "investigation_ai_disabled")

    def test_status_includes_investigation_cases_enabled(self):
        self._auth(self.user_a)
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-assistant/status/"
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json().get("investigation_cases_enabled"))

    def test_agent_propose_merge_no_auto_merge(self):
        """AC-P4-008 via agent tool."""
        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            cases_enabled=True,
        )
        a = execute_tool(
            "create_investigation_case",
            {
                "title": "Case A",
                "summary": "First open case.",
                "severity": "high",
            },
            ctx,
        )
        b = execute_tool(
            "create_investigation_case",
            {
                "title": "Case B",
                "summary": "Second open case.",
                "severity": "high",
            },
            ctx,
        )
        prop = execute_tool(
            "propose_investigation_case_merge",
            {
                "survivor_case_id": a.payload["case_id"],
                "merged_case_ids": [b.payload["case_id"]],
                "rationale": "Shared IOCs",
            },
            ctx,
        )
        self.assertEqual(prop.status, "ok")
        self.assertTrue(prop.payload["requires_human_confirm"])
        self.assertEqual(InvestigationCase.objects.get(id=b.payload["case_id"]).status, "open")

    def test_delete_case_removes_history_not_leads(self):
        """DELETE case hard-deletes Postgres case + history; leaves leads; 404 after."""
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Delete me",
                "summary": "AI triage noise case for WS-01.",
                "severity": "low",
                "evidence_citations": [self._citation(self.org_a.id)],
            },
            format="json",
        )
        self.assertEqual(create.status_code, 201)
        case_id = create.data["id"]
        InvestigationCaseHistoryEntry.objects.create(
            id="hist_del_1",
            case_id=case_id,
            sequence=1,
            entry_type=InvestigationCaseHistoryEntry.ENTRY_HUMAN_NOTE,
            summary="Note before delete",
            actor=InvestigationCaseHistoryEntry.ACTOR_HUMAN,
            created_by=self.user_a,
        )
        lead = InvestigationLead.objects.create(
            id="lead_survive_delete",
            organization=self.org_a,
            title="Keep this lead",
            summary="Should survive case delete.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user_a,
        )
        self.client.post(
            f"{self._cases(self.org_a.id)}/{case_id}/links/leads/{lead.id}/",
            format="json",
        )

        deleted = self.client.delete(f"{self._cases(self.org_a.id)}/{case_id}/")
        self.assertEqual(deleted.status_code, 204)
        self.assertFalse(InvestigationCase.objects.filter(id=case_id).exists())
        self.assertFalse(InvestigationCaseHistoryEntry.objects.filter(case_id=case_id).exists())
        self.assertTrue(InvestigationLead.objects.filter(id=lead.id).exists())

        again = self.client.get(f"{self._cases(self.org_a.id)}/{case_id}/")
        self.assertEqual(again.status_code, 404)

        # Cross-org cannot delete
        self._auth(self.user_b)
        other = self.client.post(
            f"{self._cases(self.org_b.id)}/",
            {
                "title": "Org B case",
                "summary": "Tenant isolation.",
                "severity": "medium",
            },
            format="json",
        )
        self.assertEqual(other.status_code, 201)
        self._auth(self.user_a)
        cross = self.client.delete(f"{self._cases(self.org_b.id)}/{other.data['id']}/")
        self.assertIn(cross.status_code, (403, 404))
        self.assertTrue(InvestigationCase.objects.filter(id=other.data["id"]).exists())

    def test_link_lead(self):
        lead = InvestigationLead.objects.create(
            id="lead_link_1",
            organization=self.org_a,
            title="Hypothesis",
            summary="Lead for WS-01.",
            status=InvestigationLead.STATUS_PROPOSED,
            source=InvestigationLead.SOURCE_AI_PROPOSED,
            created_by=self.user_a,
        )
        ctx = ToolContext(
            organization=self.org_a,
            actor_user_id=self.user_a.id,
            cases_enabled=True,
        )
        case = execute_tool(
            "create_investigation_case",
            {
                "title": "Link lead case",
                "summary": "Will link a lead.",
                "severity": "medium",
            },
            ctx,
        )
        linked = execute_tool(
            "link_investigation_case_lead",
            {"case_id": case.payload["case_id"], "lead_id": lead.id},
            ctx,
        )
        self.assertEqual(linked.status, "ok")
        self.assertIn(lead.id, linked.payload["linked_lead_ids"])

    def test_cross_user_case_mutations_require_ownership(self):
        """Non-owner org members cannot read, delete, close, or merge another analyst's case."""
        owner = self.user_a
        peer = make_tenant("case_peer_a", self.org_a)
        self._auth(owner)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Owner breach case",
                "summary": "Private investigation workbench case.",
                "severity": "high",
            },
            format="json",
        )
        self.assertEqual(create.status_code, 201)
        case_id = create.json()["id"]

        survivor = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Attacker survivor",
                "summary": "Attacker-controlled survivor case.",
                "severity": "medium",
            },
            format="json",
        )
        self.assertEqual(survivor.status_code, 201)
        survivor_id = survivor.json()["id"]

        self._auth(peer)
        detail = self.client.get(f"{self._cases(self.org_a.id)}/{case_id}/")
        self.assertEqual(detail.status_code, 403)
        self.assertEqual(detail.json()["code"], "case_forbidden")

        delete = self.client.delete(f"{self._cases(self.org_a.id)}/{case_id}/")
        self.assertEqual(delete.status_code, 403)
        self.assertTrue(InvestigationCase.objects.filter(id=case_id).exists())

        close = self.client.post(
            f"{self._cases(self.org_a.id)}/{case_id}/close/",
            {"close_reason": "closed by peer"},
            format="json",
        )
        self.assertEqual(close.status_code, 403)

        merge = self.client.post(
            f"{self._cases(self.org_a.id)}/merge-proposals/",
            {
                "survivor_case_id": survivor_id,
                "merged_case_ids": [case_id],
                "rationale": "hostile merge",
            },
            format="json",
        )
        self.assertEqual(merge.status_code, 403)

    def test_cross_user_case_list_mine_false_forbidden(self):
        """Non-staff org members cannot enumerate other analysts' cases via mine=false."""
        peer = make_tenant("case_peer_list", self.org_a)
        self._auth(self.user_a)
        create = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Private breach case",
                "summary": "Owner-only investigation workbench case.",
                "severity": "high",
            },
            format="json",
        )
        self.assertEqual(create.status_code, 201)

        self._auth(peer)
        resp = self.client.get(f"{self._cases(self.org_a.id)}/?mine=false")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "case_forbidden")

    def test_cross_user_merge_proposal_list_hidden(self):
        """Merge proposal listing must not expose other analysts' pending merges."""
        peer = make_tenant("case_peer_merge_list", self.org_a)
        self._auth(self.user_a)
        survivor = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Survivor case",
                "summary": "Owner survivor case.",
                "severity": "high",
            },
            format="json",
        ).json()
        merged = self.client.post(
            f"{self._cases(self.org_a.id)}/",
            {
                "title": "Merged case",
                "summary": "Owner merged case.",
                "severity": "medium",
            },
            format="json",
        ).json()
        propose = self.client.post(
            f"{self._cases(self.org_a.id)}/merge-proposals/",
            {
                "survivor_case_id": survivor["id"],
                "merged_case_ids": [merged["id"]],
                "rationale": "Shared host WS-01",
            },
            format="json",
        )
        self.assertEqual(propose.status_code, 201)

        self._auth(peer)
        listed = self.client.get(f"{self._cases(self.org_a.id)}/merge-proposals/")
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()["total"], 0)
        self.assertEqual(listed.json()["results"], [])


class InvestigationCaseCitationEnrichTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Cite", folder_path="Org_Cite", investigation_ai_enabled=True
        )

    def test_infer_index_from_label_and_prefix_forensic_source(self):
        from enterprise.investigation_cases.case_service import (
            artifact_display_name,
            enrich_document_citations,
        )

        self.assertEqual(artifact_display_name("evtx-v2"), "EVTX")
        doc_id = "ee701109f116e27576bd3737d5c04ef213a67c97da8c3a2a80a3a3793be3098f"
        cites, changed = enrich_document_citations(
            self.org,
            [
                {
                    "type": "document",
                    "id": doc_id,
                    "organization_id": self.org.id,
                    "label": f"evtx/{doc_id}",
                }
            ],
        )
        self.assertTrue(changed)
        self.assertEqual(cites[0].get("index"), "evtx")
        self.assertIn("EVTX", cites[0].get("label") or "")

    def test_human_label_keeps_title_with_source_prefix(self):
        from enterprise.investigation_cases.case_service import enrich_document_citations

        cites, changed = enrich_document_citations(
            self.org,
            [
                {
                    "type": "document",
                    "id": "abc123def456",
                    "index": "evtx",
                    "organization_id": self.org.id,
                    "label": "WMIEXEC lateral movement attempt",
                    # Pretend surface already present so ES is not required for label prefix.
                    "event_code": "4104",
                    "channel": "Microsoft-Windows-PowerShell/Operational",
                    "system_name": "ws-01.contoso.com",
                }
            ],
        )
        self.assertTrue(changed)
        self.assertEqual(cites[0]["label"], "EVTX · WMIEXEC lateral movement attempt")

    def test_surface_from_evtx_source(self):
        from enterprise.investigation_cases.case_service import _surface_from_source

        surface = _surface_from_source(
            {
                "metadata": {
                    "event_code": "4104",
                    "log_name": "Microsoft-Windows-PowerShell/Operational",
                },
                "device": {"name": "ws-01.contoso.com"},
                "unmapped": {
                    "channel": "Microsoft-Windows-PowerShell/Operational",
                    "evtx_system": {"computer": "ws-01.contoso.com", "event_id": 4104},
                },
            }
        )
        self.assertEqual(surface.get("event_code"), "4104")
        self.assertEqual(surface.get("channel"), "Microsoft-Windows-PowerShell/Operational")
        self.assertEqual(surface.get("system_name"), "ws-01.contoso.com")

    def test_surface_resolves_ocsf_time_epoch_ms_to_utc(self):
        from enterprise.investigation_cases.case_service import (
            _normalize_evidence_time_utc,
            _surface_from_source,
            enrich_document_citations,
        )

        # 1673822316660 ms → 2023-01-15T22:38:36.660Z (UTC)
        self.assertEqual(
            _normalize_evidence_time_utc(1673822316660),
            "2023-01-15T22:38:36.660000Z",
        )
        surface = _surface_from_source(
            {
                "time": 1673822316660,
                "metadata": {"event_code": "4104"},
                "device": {"name": "ws-01.contoso.com"},
            }
        )
        self.assertEqual(surface.get("time"), "2023-01-15T22:38:36.660000Z")

        cites, changed = enrich_document_citations(
            self.org,
            [
                {
                    "type": "document",
                    "id": "doc-epoch-time",
                    "index": "evtx",
                    "organization_id": self.org.id,
                    "label": "EVTX · Event 4104 · ws-01.contoso.com",
                    "event_code": "4104",
                    "channel": "Microsoft-Windows-PowerShell/Operational",
                    "system_name": "ws-01.contoso.com",
                    "time": "1673822316660",
                }
            ],
        )
        self.assertTrue(changed)
        self.assertEqual(cites[0]["time"], "2023-01-15T22:38:36.660000Z")

    def test_case_dict_does_not_persist_enrichment_or_drop_concurrent_writes(self):
        from unittest.mock import patch

        from enterprise.investigation_cases.case_service import (
            add_evidence_citations,
            case_dict,
        )

        user = make_tenant("case_dict_race_user", self.org)
        case = InvestigationCase.objects.create(
            id="ic_race_test_case",
            organization=self.org,
            title="Race case",
            summary="Concurrent citation write safety.",
            status=InvestigationCase.STATUS_OPEN,
            severity="medium",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=user,
            evidence_citations=[
                {
                    "type": "document",
                    "id": "doc_race_1",
                    "organization_id": self.org.id,
                    "label": "evtx/doc_race_1",
                }
            ],
        )
        stale = InvestigationCase.objects.get(pk=case.pk)
        add_evidence_citations(
            case,
            [
                {
                    "type": "finding",
                    "id": "find_race_2",
                    "organization_id": self.org.id,
                    "label": "Added while case_dict held stale row",
                }
            ],
            self.org.id,
        )

        with patch.object(InvestigationCase, "save", wraps=InvestigationCase.save) as mock_save:
            payload = case_dict(stale)
            mock_save.assert_not_called()
        case.refresh_from_db()

        self.assertEqual(len(case.evidence_citations), 2)
        self.assertEqual(payload["evidence_citations"][0].get("index"), "evtx")
        self.assertEqual(len(payload["evidence_citations"]), 1)

        fresh = InvestigationCase.objects.get(pk=case.pk)
        fresh_payload = case_dict(fresh)
        self.assertEqual(len(fresh_payload["evidence_citations"]), 2)

    def test_normalize_citations_preserves_malware_config(self):
        from enterprise.investigation_cases.case_service import (
            add_evidence_citations,
            normalize_citations,
        )

        cfg = {"c2": ["203.0.113.10"], "ports": [443]}
        normalized = normalize_citations(
            [
                {
                    "type": "other",
                    "id": "emulate:abc",
                    "label": "malware_config",
                    "content_type": "malware_config",
                    "config": cfg,
                    "config_sha256": "abc123",
                }
            ],
            self.org.id,
        )
        self.assertEqual(normalized[0]["content_type"], "malware_config")
        self.assertEqual(normalized[0]["config"], cfg)
        self.assertEqual(normalized[0]["config_sha256"], "abc123")

        user = make_tenant("malware_cfg_case_user", self.org)
        case = InvestigationCase.objects.create(
            id="ic_malware_cfg",
            organization=self.org,
            title="Malware cfg",
            summary="test",
            status=InvestigationCase.STATUS_OPEN,
            severity="high",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=user,
        )
        add_evidence_citations(case, normalized, self.org.id)
        case.refresh_from_db()
        cite = case.evidence_citations[0]
        self.assertEqual(cite.get("content_type"), "malware_config")
        self.assertEqual(cite.get("config"), cfg)

    def test_stale_citation_writes_merge_without_data_loss(self):
        from enterprise.investigation_cases.case_service import add_evidence_citations

        user = make_tenant("case_write_race_user", self.org)
        case = InvestigationCase.objects.create(
            id="ic_write_race_case",
            organization=self.org,
            title="Write race case",
            summary="Concurrent member writes should merge.",
            status=InvestigationCase.STATUS_OPEN,
            severity="medium",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=user,
            evidence_citations=[
                {
                    "type": "document",
                    "id": "doc_base",
                    "organization_id": self.org.id,
                    "label": "evtx/doc_base",
                }
            ],
        )
        stale = InvestigationCase.objects.get(pk=case.pk)
        add_evidence_citations(
            case,
            [
                {
                    "type": "finding",
                    "id": "find_concurrent",
                    "organization_id": self.org.id,
                    "label": "Added on fresh row",
                }
            ],
            self.org.id,
        )
        add_evidence_citations(
            stale,
            [
                {
                    "type": "finding",
                    "id": "find_stale",
                    "organization_id": self.org.id,
                    "label": "Added on stale snapshot",
                }
            ],
            self.org.id,
        )
        case.refresh_from_db()
        cite_ids = {c["id"] for c in case.evidence_citations}
        self.assertEqual(cite_ids, {"doc_base", "find_concurrent", "find_stale"})

    def test_history_dict_does_not_persist_enrichment(self):
        from enterprise.investigation_cases.case_service import history_dict
        from processor.models import InvestigationCaseHistoryEntry

        user = make_tenant("history_dict_user", self.org)
        case = InvestigationCase.objects.create(
            id="ic_history_dict_case",
            organization=self.org,
            title="History enrich",
            summary="History citation enrichment is response-only.",
            status=InvestigationCase.STATUS_OPEN,
            severity="low",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=user,
        )
        entry = InvestigationCaseHistoryEntry.objects.create(
            id="ich_history_dict_entry",
            case=case,
            sequence=1,
            entry_type=InvestigationCaseHistoryEntry.ENTRY_HUMAN_NOTE,
            summary="Note",
            actor=InvestigationCaseHistoryEntry.ACTOR_HUMAN,
            created_by=user,
            citations=[
                {
                    "type": "document",
                    "id": "doc_hist_1",
                    "organization_id": self.org.id,
                    "label": "evtx/doc_hist_1",
                }
            ],
        )
        stored_label = entry.citations[0]["label"]

        payload = history_dict(entry)
        entry.refresh_from_db()

        self.assertEqual(entry.citations[0]["label"], stored_label)
        self.assertIn("EVTX", payload["citations"][0].get("label") or "")
