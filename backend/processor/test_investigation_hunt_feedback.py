"""Spec 177 / #187: Hunt-step accept/dismiss/merge feedback."""

from __future__ import annotations

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.hunt_feedback import summarize_hunt_step_feedback
from processor.models import InvestigationLead, Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class HuntStepFeedbackTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam", folder_path="fabrikam", investigation_ai_enabled=True
        )
        self.user = make_tenant("fb_alice", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def _lead(self, **kwargs) -> InvestigationLead:
        defaults = {
            "id": kwargs.pop("id", "lead_fb_001"),
            "organization": self.org,
            "created_by": self.user,
            "title": "Ransom-note-like files on WS-01",
            "summary": "Hypothesis from ransomware Hunt step.",
            "status": InvestigationLead.STATUS_PROPOSED,
            "source": InvestigationLead.SOURCE_AI_PROPOSED,
            "hunt_step_id": "ransom-note-like-files",
            "confidence": "med",
            "confidence_reason": "USN note-like creates.",
        }
        defaults.update(kwargs)
        return InvestigationLead.objects.create(**defaults)

    def test_accept_persists_hunt_step_id_in_summary(self):
        lead = self._lead()
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-leads/{lead.id}/accept/",
            {},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["hunt_step_id"], "ransom-note-like-files")
        self.assertEqual(resp.json()["status"], "accepted")
        rows = summarize_hunt_step_feedback(self.org)
        step = next(r for r in rows if r["hunt_step_id"] == "ransom-note-like-files")
        self.assertEqual(step["accepted"], 1)
        self.assertEqual(step["dismissed"], 0)
        self.assertEqual(step["merged"], 0)

    def test_dismiss_persists_hunt_step_id_in_summary(self):
        lead = self._lead(id="lead_fb_002")
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-leads/{lead.id}/dismiss/",
            {"dismiss_reason": "Not ransomware on WS-01."},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["hunt_step_id"], "ransom-note-like-files")
        rows = summarize_hunt_step_feedback(self.org)
        step = next(r for r in rows if r["hunt_step_id"] == "ransom-note-like-files")
        self.assertEqual(step["dismissed"], 1)
        self.assertEqual(step["accepted"], 0)

    def test_merge_confirm_records_linked_lead_hunt_step(self):
        lead = self._lead(id="lead_fb_merge")
        cite = {
            "type": "finding",
            "id": "find_1",
            "organization_id": self.org.id,
            "label": "WS-01",
        }
        c1 = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-cases/",
            {
                "title": "Survivor case",
                "summary": "Primary contoso case.",
                "severity": "high",
                "iocs": [{"ioc_type": "hostname", "value": "WS-01", "citations": [cite]}],
            },
            format="json",
        ).json()
        c2 = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-cases/",
            {
                "title": "Merge candidate",
                "summary": "Related WS-01 activity.",
                "severity": "medium",
                "iocs": [{"ioc_type": "hostname", "value": "WS-01", "citations": [cite]}],
            },
            format="json",
        ).json()
        link = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-cases/{c2['id']}/links/leads/{lead.id}/",
            {},
            format="json",
        )
        self.assertEqual(link.status_code, 200, link.content)
        proposal = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-cases/merge-proposals/",
            {
                "survivor_case_id": c1["id"],
                "merged_case_ids": [c2["id"]],
                "rationale": "Shared host WS-01",
            },
            format="json",
        )
        self.assertEqual(proposal.status_code, 201, proposal.content)
        confirm = self.client.post(
            f"/api/organizations/{self.org.id}/investigation-cases/merge-proposals/"
            f"{proposal.json()['id']}/confirm/",
            {},
            format="json",
        )
        self.assertEqual(confirm.status_code, 200, confirm.content)
        rows = summarize_hunt_step_feedback(self.org)
        step = next(r for r in rows if r["hunt_step_id"] == "ransom-note-like-files")
        self.assertGreaterEqual(step["merged"], 1)

    def test_summary_is_org_scoped(self):
        self._lead()
        self.client.post(
            f"/api/organizations/{self.org.id}/investigation-leads/lead_fb_001/accept/",
            {},
            format="json",
        )
        self.assertEqual(summarize_hunt_step_feedback(self.org_b), [])

    def test_admin_changelist_shows_accept_rate(self):
        self.user.is_staff = True
        self.user.is_superuser = True
        self.user.save()
        self._lead()
        self.client.post(
            f"/api/organizations/{self.org.id}/investigation-leads/lead_fb_001/accept/",
            {},
            format="json",
        )
        from django.test import Client

        admin_client = Client()
        admin_client.force_login(self.user)
        resp = admin_client.get("/admin/processor/investigationhuntstepfeedback/")
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Accept rate")
        self.assertContains(resp, "ransom-note-like-files")
