"""Tests for Incident Timeline Phase 2 APIs (milestones + saved graph state)."""

from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization
from processor.test_tenant_permissions import make_tenant


class IncidentTimelinePhase2ApiTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme IR", folder_path="Acme_IR")
        self.other_org = Organization.objects.create(name="Other Org", folder_path="Other_Org")
        self.user = make_tenant("analyst", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_milestone_crud_and_ordering(self):
        r1 = self.client.post(
            f"/api/organizations/{self.org.id}/incident-timeline/milestones/",
            {
                "title": "Host isolated in EDR",
                "timestamp": "2026-08-27T16:00:00Z",
                "tactic": "defense_evasion",
                "source_label": "Containment",
                "host_name": "WS-01",
            },
            format="json",
        )
        self.assertEqual(r1.status_code, 201)
        m1 = r1.json()["id"]

        r2 = self.client.post(
            f"/api/organizations/{self.org.id}/incident-timeline/milestones/",
            {
                "title": "Phishing email clicked",
                "timestamp": "2026-08-27T08:00:00Z",
                "tactic": "initial_access",
                "source_label": "Phishing",
                "host_name": "Phishing Email",
                "target_host": "WS-01",
                "description": "User opened malicious HTML invoice.",
            },
            format="json",
        )
        self.assertEqual(r2.status_code, 201)
        m2 = r2.json()["id"]

        listing = self.client.get(f"/api/organizations/{self.org.id}/incident-timeline/milestones/")
        self.assertEqual(listing.status_code, 200)
        titles = [m["title"] for m in listing.json()["milestones"]]
        self.assertEqual(titles, ["Phishing email clicked", "Host isolated in EDR"])

        patch = self.client.patch(
            f"/api/organizations/{self.org.id}/incident-timeline/milestones/{m2}/",
            {"title": "Phishing lure opened"},
            format="json",
        )
        self.assertEqual(patch.status_code, 200)
        self.assertEqual(patch.json()["title"], "Phishing lure opened")

        deleted = self.client.delete(
            f"/api/organizations/{self.org.id}/incident-timeline/milestones/{m1}/"
        )
        self.assertEqual(deleted.status_code, 200)

        after = self.client.get(f"/api/organizations/{self.org.id}/incident-timeline/milestones/")
        self.assertEqual(len(after.json()["milestones"]), 1)

    def test_graph_state_save_merge_and_reset(self):
        initial = self.client.get(
            f"/api/organizations/{self.org.id}/incident-timeline/graph-state/"
        )
        self.assertEqual(initial.status_code, 200)
        self.assertEqual(initial.json()["node_positions"], {})

        p1 = self.client.patch(
            f"/api/organizations/{self.org.id}/incident-timeline/graph-state/",
            {
                "node_positions": {"host:WS-01": {"x": 120, "y": 240}},
                "node_annotations": {"host:WS-01": {"badge": "patient_zero"}},
                "custom_edges": [
                    {
                        "id": "custom-1",
                        "sourceId": "ext:phish",
                        "targetId": "host:WS-01",
                        "label": "Phishing Email",
                        "tactic": "initial_access",
                    }
                ],
                "collection_checklist": [{"id": "host:FS-01", "label": "FS-01", "ip": "10.0.0.5"}],
            },
            format="json",
        )
        self.assertEqual(p1.status_code, 200)
        data = p1.json()
        self.assertEqual(data["node_positions"]["host:WS-01"], {"x": 120, "y": 240})
        self.assertEqual(data["node_annotations"]["host:WS-01"]["badge"], "patient_zero")
        self.assertEqual(len(data["custom_edges"]), 1)
        self.assertEqual(len(data["collection_checklist"]), 1)

        # Partial patch preserves other keys.
        p2 = self.client.patch(
            f"/api/organizations/{self.org.id}/incident-timeline/graph-state/",
            {"node_positions": {}},
            format="json",
        )
        self.assertEqual(p2.status_code, 200)
        self.assertEqual(p2.json()["node_positions"], {})
        self.assertEqual(p2.json()["node_annotations"]["host:WS-01"]["badge"], "patient_zero")

    def test_cross_org_isolation(self):
        denied_list = self.client.get(
            f"/api/organizations/{self.other_org.id}/incident-timeline/milestones/"
        )
        self.assertIn(denied_list.status_code, (403, 404))
        denied_state = self.client.get(
            f"/api/organizations/{self.other_org.id}/incident-timeline/graph-state/"
        )
        self.assertIn(denied_state.status_code, (403, 404))
