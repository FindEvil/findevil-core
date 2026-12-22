"""Spec 177 / #181: Investigation Case STIX 2.1 and ATT&CK Navigator exports."""

from __future__ import annotations

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.models import Organization
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class InvestigationCaseExportTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(
            name="Org Contoso", folder_path="contoso", investigation_ai_enabled=True
        )
        self.org_b = Organization.objects.create(
            name="Org Fabrikam", folder_path="fabrikam", investigation_ai_enabled=True
        )
        self.user_a = make_tenant("export_alice", self.org_a)
        self.user_b = make_tenant("export_bob", self.org_b)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user_a)
        cite = {
            "type": "finding",
            "id": "find_1",
            "organization_id": self.org_a.id,
            "label": "WS-01 activity",
        }
        created = self.client.post(
            f"/api/organizations/{self.org_a.id}/investigation-cases/",
            {
                "title": "Lateral movement on WS-01",
                "summary": "Observed T1021.002 and T1047 against WS-01.",
                "severity": "high",
                "iocs": [
                    {
                        "ioc_type": "hostname",
                        "value": "WS-01",
                        "citations": [cite],
                    },
                    {
                        "ioc_type": "sha256",
                        "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "citations": [cite],
                    },
                    {
                        "ioc_type": "domain",
                        "value": "evil.contoso.test",
                        "citations": [cite],
                    },
                    {
                        "ioc_type": "ip",
                        "value": "10.0.0.50",
                        "citations": [cite],
                    },
                ],
            },
            format="json",
        )
        self.assertEqual(created.status_code, 201, created.content)
        self.case_id = created.json()["id"]

    def test_stix_bundle_export(self):
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-cases/{self.case_id}/export/stix/"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["type"], "bundle")
        self.assertTrue(str(data["id"]).startswith("bundle--"))
        types = {obj.get("type") for obj in data["objects"]}
        self.assertIn("indicator", types)
        patterns = " ".join(obj.get("pattern") or "" for obj in data["objects"])
        self.assertIn("file:hashes.'SHA-256'", patterns)
        self.assertIn("ws-01", str(data).lower())

    def test_attack_navigator_export(self):
        resp = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-cases/"
            f"{self.case_id}/export/attack-navigator/"
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertIn("versions", data)
        self.assertIn("navigator", data["versions"])
        self.assertIn("attack", data["versions"])
        techniques = data.get("techniques") or []
        ids = {t.get("techniqueID") for t in techniques}
        self.assertTrue({"T1021.002", "T1047"} & ids)

    def test_cross_org_export_denied(self):
        self.client.force_authenticate(user=self.user_b)
        stix = self.client.get(
            f"/api/organizations/{self.org_a.id}/investigation-cases/{self.case_id}/export/stix/"
        )
        self.assertIn(stix.status_code, (403, 404))
        nav = self.client.get(
            f"/api/organizations/{self.org_b.id}/investigation-cases/{self.case_id}/export/attack-navigator/"
        )
        self.assertEqual(nav.status_code, 404)
