"""Google Workspace BEC connector tests with mocked HTTP."""

from __future__ import annotations

from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.bec_connectors.google_workspace.client import GoogleBecClient
from processor.bec_connectors.google_workspace.collection import (
    collect_google_bec,
    probe_google_sources,
)
from processor.models import (
    BecEvidenceBatch,
    Organization,
    OrganizationGoogleWorkspaceBecIntegration,
    UserProfile,
)

User = get_user_model()


@override_settings(
    GOOGLE_BEC_SERVICE_ACCOUNT_JSON="",
    GOOGLE_BEC_SERVICE_ACCOUNT_EMAIL="bec@findevil.iam.gserviceaccount.com",
    GOOGLE_BEC_SERVICE_ACCOUNT_PRIVATE_KEY_PEM=(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOwIBAAJBALRiMLAHudeSA0mZ\nkey\n-----END RSA PRIVATE KEY-----"
    ),
    GOOGLE_BEC_SERVICE_ACCOUNT_CLIENT_ID="123456789",
)
class GoogleBecConnectorTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Acme Google",
            folder_path="acme-google-bec-test",
        )
        self.user = User.objects.create_user(
            username="staff-g-bec", password="test-pass-123", is_staff=True
        )
        UserProfile.get_or_create_for_user(self.user)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.integration = OrganizationGoogleWorkspaceBecIntegration.objects.create(
            organization=self.org,
            primary_domain="contoso.com",
            impersonate_admin="admin@contoso.com",
            collection_cursors={},
        )

    def _mock_session(self):
        session = mock.Mock()

        def post(url, data=None, timeout=60):
            resp = mock.Mock()
            resp.status_code = 200
            resp.json.return_value = {"access_token": "google-token"}
            return resp

        def get(url, headers=None, params=None, timeout=120):
            resp = mock.Mock()
            resp.status_code = 200
            if "reports" in url:
                app = url.rstrip("/").split("/")[-1]
                resp.json.return_value = {
                    "items": [
                        {
                            "id": {"time": "2026-01-01T00:00:00Z", "uniqueQualifier": app},
                            "events": [{"type": "login", "name": "login_success"}],
                        }
                    ]
                }
            elif "directory/v1/users" in url and "/tokens" not in url:
                resp.json.return_value = {
                    "users": [{"primaryEmail": "alice@contoso.com", "id": "user-1"}],
                }
            elif "tokens" in url:
                resp.json.return_value = {"items": [{"clientId": "oauth-client", "etag": "t1"}]}
            elif "gmail.googleapis.com" in url:
                resp.json.return_value = {
                    "filters": [],
                    "sendAs": [{"sendAsEmail": "a@contoso.com"}],
                }
            elif "alertcenter" in url:
                resp.json.return_value = {
                    "alerts": [{"alertId": "alert-1", "type": "User reported phishing"}]
                }
            else:
                resp.json.return_value = {}
            return resp

        session.post.side_effect = post
        session.get.side_effect = get
        return session

    def _build_client(self) -> GoogleBecClient:
        client = GoogleBecClient(
            impersonate_admin=self.integration.impersonate_admin,
            transport=self._mock_session(),
        )
        # Avoid JWT/certificate flakiness when the full Django suite runs; HTTP is mocked.
        client._token = "google-token"
        return client

    def test_probe_and_collect(self):
        client = self._build_client()
        probe_google_sources(self.org, self.integration, client=client)
        self.integration.refresh_from_db()
        stats = collect_google_bec(self.org, self.integration, client=client)
        self.assertEqual(stats.get("errors"), [], stats.get("errors"))
        self.assertGreater(stats["records"], 0)
        self.assertTrue(BecEvidenceBatch.objects.filter(organization=self.org).exists())

    def test_connection_test_endpoint(self):
        with mock.patch(
            "processor.views_bec.probe_google_sources",
            return_value=[],
        ):
            res = self.client.post(
                f"/api/organizations/{self.org.id}/integrations/google-workspace-bec/connection-test/"
            )
        self.assertEqual(res.status_code, 200)
