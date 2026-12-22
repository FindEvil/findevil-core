"""Detection library list is metadata-only; rule bodies load on detail."""

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Detection

SIGMA_BODY = (
    "title: Suspicious PowerShell\n"
    "id: 11111111-2222-3333-4444-555555555555\n"
    "logsource:\n"
    "  product: windows\n"
    "detection:\n"
    "  selection:\n"
    "    Image|endswith: '\\\\powershell.exe'\n"
    "  condition: selection\n"
    "level: high\n"
)


class DetectionLibraryApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="library_user", password="pass")
        self.client = APIClient()
        self.detection = Detection.objects.create(
            name="proc_creation_suspicious_powershell",
            description="Imported from SigmaHQ/sigma (windows)",
            type="sigma",
            content=SIGMA_BODY,
            source_repo="https://github.com/SigmaHQ/sigma",
            source_path="windows/process_creation/proc_creation_suspicious_powershell.yml",
            category="windows",
            is_enabled=True,
        )

    def test_list_requires_authentication(self):
        res = self.client.get("/api/detections/")
        self.assertEqual(res.status_code, 401)

    def test_detail_requires_authentication(self):
        res = self.client.get(f"/api/detections/{self.detection.id}/")
        self.assertEqual(res.status_code, 401)

    def test_list_omits_rule_body_and_parsed_rule_id(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/detections/")
        self.assertEqual(res.status_code, 200)
        rows = res.json()["detections"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], self.detection.id)
        self.assertEqual(row["name"], "proc_creation_suspicious_powershell")
        self.assertEqual(row["type"], "sigma")
        self.assertEqual(row["category"], "windows")
        self.assertTrue(row["is_enabled"])
        self.assertNotIn("content", row)
        self.assertNotIn("rule_id", row)

    def test_detail_returns_rule_body(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get(f"/api/detections/{self.detection.id}/")
        self.assertEqual(res.status_code, 200)
        row = res.json()["detection"]
        self.assertEqual(row["id"], self.detection.id)
        self.assertEqual(row["content"], SIGMA_BODY)
        self.assertEqual(row["rule_id"], "11111111-2222-3333-4444-555555555555")

    def test_detail_unknown_detection_returns_404(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/detections/999999/")
        self.assertEqual(res.status_code, 404)
