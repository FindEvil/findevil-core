"""Tests for deterministic Investigation Case identity attachment."""

from __future__ import annotations

from django.test import TestCase, override_settings

from enterprise.investigation_cases.identity_attach import (
    attach_identities_for_triage_job,
    extract_account_hints,
    resolve_identity,
)
from processor.models import InvestigationCase, Organization, OrganizationIdentity
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class IdentityAttachTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="Org_Contoso",
            investigation_ai_enabled=True,
        )
        self.user = make_tenant("ident_attach_user", self.org)
        self.host_admin = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name=r"ws-01\Administrator",
            sid="S-1-5-21-111-222-333-500",
            username_variants=[r"ws-01\Administrator", "Administrator", "administrator"],
            system_names=["WS-01", "ws-01.contoso.com"],
            is_machine_account=False,
        )
        self.other_admin = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name=r"ws-02\Administrator",
            username_variants=[r"ws-02\Administrator", "Administrator"],
            system_names=["WS-02"],
            is_machine_account=False,
        )
        self.alice = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name=r"contoso\alice",
            sid="S-1-5-21-111-222-333-1001",
            username_variants=[r"contoso\alice", "alice"],
            is_machine_account=False,
        )

    def test_extract_user_domain_from_wmiexec_command(self):
        hints = extract_account_hints(
            [
                {
                    "name": "get_document",
                    "status": "ok",
                    "_result_for_model": {
                        "_id": "doc1",
                        "_index": "evtx",
                        "_source": {
                            "device": {"name": "ws-01.contoso.com"},
                            "search_blob": (
                                "invoke-wmiexec -target 10.10.10.11 -domain CONTOSO "
                                "-user Administrator -hash 'aabbccdd'"
                            ),
                        },
                    },
                    "_citation_meta": {"doc_id": "doc1", "index": "evtx"},
                }
            ]
        )
        self.assertIn("Administrator", hints["users"])
        self.assertTrue(any(d.lower() == "contoso" for d in hints["domains"]))
        self.assertTrue(any(u.lower() == "administrator" for _, u in hints["pairs"]))

    def test_resolve_administrator_uses_host_when_ambiguous(self):
        # Bare Administrator is ambiguous (ws-01 and ws-02).
        self.assertIsNone(resolve_identity(self.org, user="Administrator"))
        hit = resolve_identity(self.org, user="Administrator", hosts=["ws-01.contoso.com"])
        self.assertIsNotNone(hit)
        self.assertEqual(hit.id, self.host_admin.id)

    def test_resolve_domain_user(self):
        hit = resolve_identity(self.org, user="alice", domain="contoso")
        self.assertEqual(hit.id, self.alice.id)

    def test_attach_identities_for_triage_job(self):
        case = InvestigationCase.objects.create(
            id="ic_test_ident_attach_001",
            organization=self.org,
            title="Lateral movement",
            summary="WMIEXEC with stolen admin credentials.",
            status=InvestigationCase.STATUS_OPEN,
            severity="high",
            source=InvestigationCase.SOURCE_AI_CREATED,
            created_by=self.user,
            triage_job_id="job_test_ident_attach",
            evidence_citations=[],
            identity_refs=[],
            iocs=[],
            malware_families=[],
            linked_lead_ids=[],
            linked_triage_job_ids=["job_test_ident_attach"],
        )
        tool_summaries = [
            {
                "name": "create_investigation_case",
                "status": "ok",
                "_result_for_model": {"case_id": case.id, "case": {"id": case.id}},
            },
            {
                "name": "get_document",
                "status": "ok",
                "_result_for_model": {
                    "_id": "doc_wmiexec_1",
                    "_index": "evtx",
                    "_source": {
                        "device": {"name": "ws-01.contoso.com"},
                        "search_blob": (
                            "invoke-wmiexec -target 10.0.0.5 -domain CONTOSO "
                            "-user Administrator -hash aabbccddeeff00112233445566778899"
                        ),
                    },
                },
                "_citation_meta": {
                    "doc_id": "doc_wmiexec_1",
                    "index": "evtx",
                    "label": "WMIEXEC lateral movement attempt",
                },
            },
        ]
        stats = attach_identities_for_triage_job(
            self.org,
            triage_job_id="job_test_ident_attach",
            tool_summaries=tool_summaries,
        )
        self.assertGreaterEqual(stats["identities_attached"], 1)
        case.refresh_from_db()
        ids = {int(r["identity_id"]) for r in (case.identity_refs or [])}
        self.assertIn(self.host_admin.id, ids)
        self.assertTrue(case.evidence_citations)
        attached = next(
            r for r in case.identity_refs if int(r["identity_id"]) == self.host_admin.id
        )
        self.assertEqual(attached.get("sid"), self.host_admin.sid)

    def test_case_dict_backfills_sid(self):
        from enterprise.investigation_cases.case_service import case_dict

        case = InvestigationCase.objects.create(
            id="ic_test_ident_sid_backfill",
            organization=self.org,
            title="SID backfill",
            summary="Identity without sid stored.",
            status=InvestigationCase.STATUS_OPEN,
            severity="medium",
            source=InvestigationCase.SOURCE_HUMAN_CREATED,
            created_by=self.user,
            evidence_citations=[],
            identity_refs=[
                {
                    "identity_id": self.alice.id,
                    "label": r"contoso\alice",
                    "citations": [
                        {
                            "type": "document",
                            "id": "doc1",
                            "index": "evtx",
                            "organization_id": self.org.id,
                        }
                    ],
                }
            ],
            iocs=[],
            malware_families=[],
            linked_lead_ids=[],
            linked_triage_job_ids=[],
        )
        payload = case_dict(case)
        ref = payload["identity_refs"][0]
        self.assertEqual(ref.get("sid"), self.alice.sid)
