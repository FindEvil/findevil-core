"""API tests for record-comment presence (search/timeline overlay)."""

from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, RecordComment
from processor.test_tenant_permissions import make_tenant


class RecordCommentPresenceTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.user = make_tenant("alice", self.org)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        RecordComment.objects.create(
            organization=self.org,
            es_index="artifacts-acme",
            es_doc_id="doc-1",
            author=self.user,
            body="Noted on this event.",
        )

    def test_presence_flags_commented_records(self):
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/record-comments/presence/",
            {
                "records": [
                    {"es_index": "artifacts-acme", "es_doc_id": "doc-1"},
                    {"es_index": "artifacts-acme", "es_doc_id": "doc-2"},
                ]
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        presence = resp.json()["presence"]
        self.assertTrue(presence["artifacts-acme::doc-1"])
        self.assertFalse(presence["artifacts-acme::doc-2"])

    def test_presence_include_authors_returns_commenter_preview(self):
        RecordComment.objects.create(
            organization=self.org,
            es_index="artifacts-acme",
            es_doc_id="doc-1",
            author=self.user,
            body="Follow-up note confirming lateral movement.",
        )
        resp = self.client.post(
            f"/api/organizations/{self.org.id}/record-comments/presence/",
            {
                "include_authors": True,
                "records": [
                    {"es_index": "artifacts-acme", "es_doc_id": "doc-1"},
                    {"es_index": "artifacts-acme", "es_doc_id": "doc-2"},
                ],
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["authors"]["artifacts-acme::doc-1"][0]["username"], "alice")
        self.assertEqual(data["authors"]["artifacts-acme::doc-2"], [])
        latest = data["latest_comments"]["artifacts-acme::doc-1"]
        self.assertEqual(latest["count"], 2)
        self.assertEqual(latest["body"], "Follow-up note confirming lateral movement.")
        self.assertEqual(latest["author"]["username"], "alice")
        self.assertNotIn("artifacts-acme::doc-2", data["latest_comments"])
