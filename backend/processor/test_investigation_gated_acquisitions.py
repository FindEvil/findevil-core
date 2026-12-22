"""Spec 177 / #179: gated Acquisitions — always human-approved."""

from __future__ import annotations

from unittest.mock import patch

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from enterprise.investigation_assistant.mcp.catalog import list_mcp_tools
from enterprise.investigation_assistant.tools.executors import ToolContext, execute_tool
from processor.models import (
    AcquisitionJob,
    InvestigationCollectionRequest,
    InvestigationTriageJob,
    Organization,
    System,
)
from processor.test_tenant_permissions import make_tenant


@override_settings(INVESTIGATION_AI_GLOBAL_ENABLED=True)
class GatedAcquisitionToolTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(
            name="Org Contoso",
            folder_path="contoso",
            investigation_ai_enabled=True,
            ai_artifact_collection_enabled=False,
        )
        self.user = make_tenant("acq_alice", self.org)
        self.system = System.objects.create(
            organization=self.org, name="WS-01", folder_path="WS-01"
        )
        self.job = InvestigationTriageJob.objects.create(
            id="job_acq_001",
            organization=self.org,
            created_by=self.user,
            status=InvestigationTriageJob.STATUS_RUNNING,
            trigger=InvestigationTriageJob.TRIGGER_MANUAL,
            idempotency_key="acq-idem-001",
            playbook_id="ransomware-triage",
            playbook_version="1.0.0",
            context={},
            budgets={},
            usage={},
            progress={},
        )
        self.ctx = ToolContext(
            organization=self.org,
            actor_user_id=self.user.id,
            triage_job_id=self.job.id,
        )

    def test_flag_off_rejects_request(self):
        result = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": ["prefetch"],
                "justification": "Missing prefetch on WS-01.",
            },
            self.ctx,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "collection_disabled")
        self.assertEqual(InvestigationCollectionRequest.objects.count(), 0)
        self.assertEqual(AcquisitionJob.objects.count(), 0)

    def test_types_outside_allowlist_rejected(self):
        self.org.ai_artifact_collection_enabled = True
        self.org.save(update_fields=["ai_artifact_collection_enabled"])
        result = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": ["chrome_history", "prefetch"],
                "justification": "Not allowlisted.",
            },
            self.ctx,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "artifact_type_not_allowed")
        self.assertEqual(AcquisitionJob.objects.count(), 0)

    def test_request_creates_pending_approval_not_live_pull(self):
        self.org.ai_artifact_collection_enabled = True
        self.org.save(update_fields=["ai_artifact_collection_enabled"])
        result = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": ["prefetch", "evtx:Security", "mft"],
                "justification": "Hunt needs Security EVTX and MFT on WS-01.",
            },
            self.ctx,
        )
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.payload["status"], "pending_approval")
        request_id = result.payload["request_id"]
        row = InvestigationCollectionRequest.objects.get(id=request_id)
        self.assertEqual(row.status, InvestigationCollectionRequest.STATUS_PENDING_APPROVAL)
        self.assertEqual(row.organization_id, self.org.id)
        self.assertIsNone(row.acquisition_job_id)
        self.assertEqual(AcquisitionJob.objects.count(), 0)

        status = execute_tool("check_collection_status", {"request_id": request_id}, self.ctx)
        self.assertEqual(status.status, "ok")
        self.assertEqual(status.payload["status"], "pending_approval")
        self.assertEqual(status.payload["request_id"], request_id)

    def test_per_job_host_and_type_caps(self):
        self.org.ai_artifact_collection_enabled = True
        self.org.save(update_fields=["ai_artifact_collection_enabled"])
        too_many_types = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": [
                    "prefetch",
                    "evtx:Security",
                    "evtx:Sysmon",
                    "evtx:System",
                    "evtx:Microsoft-Windows-PowerShell/Operational",
                    "mft",
                    "usnjrnl",
                    "amcache",
                    "srum",
                ],
                "justification": "Too many types.",
            },
            self.ctx,
        )
        self.assertEqual(too_many_types.status, "error")
        self.assertEqual(too_many_types.error_code, "collection_cap_exceeded")

        for i in range(3):
            host = System.objects.create(
                organization=self.org, name=f"HOST-{i}", folder_path=f"HOST-{i}"
            )
            ok = execute_tool(
                "request_artifact_collection",
                {
                    "system_id": host.id,
                    "artifact_types": ["prefetch"],
                    "justification": "Cap probe.",
                },
                self.ctx,
            )
            self.assertEqual(ok.status, "ok", ok.payload)
        fourth = System.objects.create(organization=self.org, name="HOST-3", folder_path="HOST-3")
        blocked = execute_tool(
            "request_artifact_collection",
            {
                "system_id": fourth.id,
                "artifact_types": ["prefetch"],
                "justification": "Fourth host.",
            },
            self.ctx,
        )
        self.assertEqual(blocked.status, "error")
        self.assertEqual(blocked.error_code, "collection_cap_exceeded")

    @patch("processor.acquisition_job_service.queue_acquisition_job")
    def test_human_approve_enqueues_existing_acquisition_path(self, mock_queue):
        self.org.ai_artifact_collection_enabled = True
        self.org.save(update_fields=["ai_artifact_collection_enabled"])
        created = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": ["prefetch", "amcache"],
                "justification": "Need execution artifacts on WS-01.",
            },
            self.ctx,
        )
        request_id = created.payload["request_id"]
        client = APIClient()
        client.force_authenticate(user=self.user)
        resp = client.post(
            f"/api/organizations/{self.org.id}/investigation-collection-requests/"
            f"{request_id}/approve/",
            {},
            format="json",
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        row = InvestigationCollectionRequest.objects.get(id=request_id)
        self.assertIn(
            row.status,
            (
                InvestigationCollectionRequest.STATUS_APPROVED,
                InvestigationCollectionRequest.STATUS_RUNNING,
                InvestigationCollectionRequest.STATUS_DONE,
            ),
        )
        self.assertIsNotNone(row.acquisition_job_id)
        self.assertEqual(AcquisitionJob.objects.filter(system=self.system).count(), 1)
        mock_queue.assert_called_once()
        status = execute_tool("check_collection_status", {"request_id": request_id}, self.ctx)
        self.assertNotEqual(status.payload["status"], "pending_approval")

    def test_cross_org_status_hidden(self):
        self.org.ai_artifact_collection_enabled = True
        self.org.save(update_fields=["ai_artifact_collection_enabled"])
        created = execute_tool(
            "request_artifact_collection",
            {
                "system_id": self.system.id,
                "artifact_types": ["prefetch"],
                "justification": "Isolation probe.",
            },
            self.ctx,
        )
        org_b = Organization.objects.create(
            name="Org Fabrikam",
            folder_path="fabrikam",
            investigation_ai_enabled=True,
            ai_artifact_collection_enabled=True,
        )
        user_b = make_tenant("acq_bob", org_b)
        ctx_b = ToolContext(organization=org_b, actor_user_id=user_b.id)
        result = execute_tool(
            "check_collection_status",
            {"request_id": created.payload["request_id"]},
            ctx_b,
        )
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error_code, "not_found")

    def test_describe_capability_and_off_mcp(self):
        result = execute_tool("describe_capability", {"topic": "tools"}, self.ctx)
        self.assertIn("request_artifact_collection", result.payload["tools"])
        self.assertIn("check_collection_status", result.payload["tools"])
        names = {t["name"] for t in list_mcp_tools()}
        self.assertNotIn("request_artifact_collection", names)
        self.assertNotIn("check_collection_status", names)
