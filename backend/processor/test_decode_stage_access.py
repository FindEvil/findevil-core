"""Access control tests for decode-stage artifact reads."""

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from enterprise.investigation_assistant.decode_stages import upsert_decode_stage
from processor.models import InvestigationDecodeStageArtifact, Organization, UserProfile


class DecodeStageArtifactAccessTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Acme",
            folder_path="org_acme_decode",
            investigation_ai_enabled=True,
            investigation_malware_analysis_enabled=True,
        )
        self.owner = User.objects.create_user(username="owner", password="testpass123")
        self.other = User.objects.create_user(username="other", password="testpass123")
        owner_profile, _ = UserProfile.get_or_create_for_user(self.owner)
        owner_profile.organization = self.org
        owner_profile.save(update_fields=["organization"])
        other_profile, _ = UserProfile.get_or_create_for_user(self.other)
        other_profile.organization = self.org
        other_profile.save(update_fields=["organization"])
        self.client = APIClient()
        upsert_decode_stage(
            organization=self.org,
            index="evtx-v2",
            doc_id="doc-secret-1",
            stage={
                "id": "final",
                "label": "Config",
                "kind": "malware_config",
                "preview": "c2=hxxp://evil.example",
                "sha256": "b" * 64,
                "byte_length": 24,
            },
            created_by_user_id=self.owner.id,
        )

    def test_owner_can_read_decode_stage_artifact(self):
        self.client.force_authenticate(user=self.owner)
        res = self.client.get(
            f"/api/organizations/{self.org.id}/decode-stage-artifacts/",
            {"index": "evtx-v2", "doc_id": "doc-secret-1"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("stages", res.json())

    def test_other_org_member_cannot_read_decode_stage_artifact(self):
        self.client.force_authenticate(user=self.other)
        res = self.client.get(
            f"/api/organizations/{self.org.id}/decode-stage-artifacts/",
            {"index": "evtx-v2", "doc_id": "doc-secret-1"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "decode_stage_forbidden")

    def test_legacy_artifact_without_owner_denied_for_non_staff(self):
        InvestigationDecodeStageArtifact.objects.filter(
            organization=self.org, index="evtx-v2", doc_id="doc-secret-1"
        ).update(created_by=None)
        self.client.force_authenticate(user=self.owner)
        res = self.client.get(
            f"/api/organizations/{self.org.id}/decode-stage-artifacts/",
            {"index": "evtx-v2", "doc_id": "doc-secret-1"},
        )
        self.assertEqual(res.status_code, 403)
