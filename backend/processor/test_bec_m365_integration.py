"""Microsoft 365 BEC connector tests with mocked HTTP."""

from __future__ import annotations

from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.bec_connectors.m365.client import M365BecClient, M365HttpTransport
from processor.bec_connectors.m365.collection import collect_m365_bec, probe_m365_sources
from processor.bec_connectors.sources import M365_SOURCE_UAL_GRAPH, M365_SOURCE_UAL_MANAGEMENT_API
from processor.models import (
    BecEvidenceBatch,
    Organization,
    OrganizationMicrosoft365BecIntegration,
    UserProfile,
)

User = get_user_model()

MANAGEMENT_JSONL = (
    '{"CreationTime":"2026-01-01T00:00:00","Operation":"Set-Mailbox",'
    '"AuditData":{"ObjectId":"alice@contoso.com"}}\n'
)


@override_settings(
    M365_BEC_APP_CLIENT_ID="test-client-id",
    M365_BEC_CERT_PRIVATE_KEY_PEM="-----BEGIN RSA PRIVATE KEY-----\nMIIBOwIBAAJBALRiMLAHudeSA0mZ\ntest\n-----END RSA PRIVATE KEY-----",
    M365_BEC_CERT_THUMBPRINT="abc123",
    M365_BEC_FRONTEND_BASE_URL="http://localhost:3000",
    M365_BEC_PURVIEW_AUDIT_POLL_INTERVAL_SEC=0,
)
class M365BecConnectorTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme BEC", folder_path="acme-bec")
        self.user = User.objects.create_user(
            username="staff", password="test-pass-123", is_staff=True
        )
        UserProfile.get_or_create_for_user(self.user)
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)
        self.integration = OrganizationMicrosoft365BecIntegration.objects.create(
            organization=self.org,
            tenant_id="contoso-tenant-id",
            cloud_region="commercial",
            consent_status="granted",
        )

    def _mock_transport(self):
        transport = mock.Mock(spec=M365HttpTransport)

        def token_post(url, *, data, timeout=60):
            return {"access_token": "fake-token", "expires_in": 3600}

        transport.post_form.side_effect = token_post

        def get_json(url, headers=None, params=None, timeout=120):
            if "signIns" in url:
                return {"value": [{"id": "signin-1"}]}
            if "directoryAudits" in url:
                return {"value": [{"id": "dir-1"}]}
            if "oauth2PermissionGrants" in url:
                return {"value": [{"id": "grant-1"}]}
            if "appRoleAssignedTo" in url:
                return {"value": [{"id": "assign-1", "principalId": "p1"}]}
            if "servicePrincipals" in url:
                return {"value": [{"id": "sp-1", "appId": "00000000-0000-0000-0000-000000000001"}]}
            if "directoryRoles" in url:
                return {"value": [{"id": "role-1", "displayName": "Global Reader"}]}
            if "graph.microsoft.com" in url and "/devices" in url:
                return {"value": [{"id": "dev-1", "displayName": "WS-01"}]}
            if "messageTraces" in url:
                return {"value": [{"id": "trace-1", "subject": "Invoice"}]}
            if "/security/auditLog/queries/" in url and "/records" in url:
                return {
                    "value": [
                        {
                            "id": "rec-1",
                            "auditData": {"Operation": "Send", "ObjectId": "alice@contoso.com"},
                        }
                    ]
                }
            if "/security/auditLog/queries/" in url:
                return {"id": "query-1", "status": "succeeded"}
            if "authentication/methods" in url:
                return {"value": [{"id": "m1", "@odata.type": "microsoft.graph.passwordMethod"}]}
            if "/users" in url and "messageRules" not in url and "mailboxSettings" not in url:
                return {
                    "value": [
                        {"id": "user-1", "userPrincipalName": "alice@contoso.com"},
                    ]
                }
            if "mailboxSettings" in url:
                return {"forwardingSmtpAddress": "fwd@fabrikam.com"}
            if "messageRules" in url:
                return {"value": [{"id": "rule-1", "displayName": "hidden"}]}
            return {"value": []}

        transport.get_json.side_effect = get_json

        def get_json_or_list(url, headers=None, params=None, timeout=120):
            if "activity/feed" in url:
                return [
                    {
                        "contentId": "ual-blob-1",
                        "contentUri": "https://manage.example.test/blob/ual-blob-1",
                    }
                ]
            return get_json(url, headers=headers, params=params, timeout=timeout)

        transport.get_json_or_list.side_effect = get_json_or_list

        def get_text(url, headers=None, timeout=300):
            if "manage.example.test" in url:
                return MANAGEMENT_JSONL
            return ""

        transport.get_text.side_effect = get_text

        def post_json(url, headers=None, json_body=None, timeout=120):
            return {"id": "query-1", "status": "succeeded"}

        transport.post_json.side_effect = post_json
        return transport

    @mock.patch("processor.bec_connectors.m365.client.graph_token", return_value="fake-token")
    @mock.patch(
        "processor.bec_connectors.m365.client.management_api_token", return_value="fake-token"
    )
    def test_probe_records_gaps_for_powershell(self, _mgmt, _graph):
        client = M365BecClient(
            tenant_id=self.integration.tenant_id,
            cloud="commercial",
            transport=self._mock_transport(),
        )
        results = probe_m365_sources(self.org, self.integration, client=client)
        gap_ids = [r.source_id for r in results if r.status.value == "gap"]
        self.assertIn("m365.exchange.powershell_forwarding_delegates", gap_ids)

    @mock.patch("processor.bec_connectors.m365.client.graph_token", return_value="fake-token")
    @mock.patch(
        "processor.bec_connectors.m365.client.management_api_token", return_value="fake-token"
    )
    def test_collect_stores_evidence_batches(self, _mgmt, _graph):
        client = M365BecClient(
            tenant_id=self.integration.tenant_id,
            cloud="commercial",
            transport=self._mock_transport(),
        )
        stats = collect_m365_bec(self.org, self.integration, client=client, user_limit=1)
        self.assertGreater(stats["records"], 0)
        self.assertGreater(BecEvidenceBatch.objects.filter(organization=self.org).count(), 0)

    @mock.patch("processor.bec_connectors.m365.client.graph_token", return_value="fake-token")
    @mock.patch(
        "processor.bec_connectors.m365.client.management_api_token", return_value="fake-token"
    )
    def test_collect_stores_ual_audit_payloads_not_descriptors(self, _mgmt, _graph):
        client = M365BecClient(
            tenant_id=self.integration.tenant_id,
            cloud="commercial",
            transport=self._mock_transport(),
        )
        collect_m365_bec(self.org, self.integration, client=client, user_limit=1)
        mgmt_batch = (
            BecEvidenceBatch.objects.filter(
                organization=self.org, source_id=M365_SOURCE_UAL_MANAGEMENT_API
            )
            .order_by("-id")
            .first()
        )
        self.assertIsNotNone(mgmt_batch)
        mgmt_records = (mgmt_batch.payload or {}).get("records") or []
        self.assertTrue(mgmt_records)
        self.assertTrue(any(r.get("Operation") for r in mgmt_records))
        self.assertFalse(any(set(r.keys()) == {"contentId"} for r in mgmt_records))

        graph_batch = (
            BecEvidenceBatch.objects.filter(organization=self.org, source_id=M365_SOURCE_UAL_GRAPH)
            .order_by("-id")
            .first()
        )
        self.assertIsNotNone(graph_batch)
        graph_records = (graph_batch.payload or {}).get("records") or []
        self.assertTrue(graph_records)
        self.assertTrue(
            any((r.get("auditData") or {}).get("Operation") for r in graph_records),
        )

    def test_admin_consent_callback_redirects_to_frontend(self):
        self.integration.admin_consent_state = "state-token"
        self.integration.save(update_fields=["admin_consent_state"])
        with mock.patch("processor.views_bec.probe_m365_sources") as probe:
            probe.return_value = []
            with mock.patch("processor.views_bec._queue_m365_collection"):
                res = self.client.get(
                    "/api/bec/microsoft365/admin-consent/callback/",
                    {"state": "state-token", "tenant": "new-tenant-id"},
                )
        self.assertEqual(res.status_code, 302)
        self.assertIn(f"/organization/{self.org.id}/settings", res["Location"])
        self.assertIn("bec_m365_consent=granted", res["Location"])
        self.integration.refresh_from_db()
        self.assertEqual(self.integration.tenant_id, "new-tenant-id")
