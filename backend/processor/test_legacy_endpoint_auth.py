"""Regression tests for legacy Django endpoints that must not be anonymously reachable."""

import tempfile

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.models import CompressedFile, Organization
from processor.test_tenant_permissions import make_tenant


class LegacyEndpointAuthTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.org = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.other = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.staff = User.objects.create_user(username="staff", password="pass", is_staff=True)
        self.tenant = make_tenant("tenant_a", self.org)
        self.evidence = CompressedFile.objects.create(organization=self.other, status="Pending")

    def test_anonymous_create_case_post_rejected(self):
        before = Organization.objects.count()
        for path in ("/create_case/", "/api/create_case/"):
            response = self.client.post(
                path,
                {"name": "Contoso", "description": "lab"},
            )
            self.assertEqual(response.status_code, 401)
        self.assertEqual(Organization.objects.count(), before)
        self.assertFalse(Organization.objects.filter(name="Contoso").exists())

    def test_tenant_create_case_post_rejected(self):
        self.client.force_authenticate(user=self.tenant)
        response = self.client.post(
            "/api/create_case/",
            {"name": "Contoso", "description": "lab"},
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "staff_required")
        self.assertFalse(Organization.objects.filter(name="Contoso").exists())

    def test_staff_create_case_get_allowed(self):
        self.client.force_authenticate(user=self.staff)
        response = self.client.get("/api/create_case/")
        self.assertEqual(response.status_code, 200)

    @override_settings(MEDIA_ROOT=tempfile.mkdtemp())
    def test_staff_create_case_post_creates_organization(self):
        self.client.force_authenticate(user=self.staff)
        response = self.client.post(
            "/create_case/",
            {"name": "Contoso", "description": "lab"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(Organization.objects.filter(name="Contoso").exists())

    def test_upload_file_requires_staff(self):
        for path in ("/upload/", "/api/upload/"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 401)

        self.client.force_authenticate(user=self.tenant)
        response = self.client.post("/upload/", {})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "staff_required")

        self.client.force_authenticate(user=self.staff)
        response = self.client.get("/api/upload/")
        self.assertEqual(response.status_code, 200)
        response = self.client.post("/api/upload/", {})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["files"], [])

    def test_anonymous_process_confirmed_files_rejected(self):
        for path in ("/process/", "/api/process/"):
            response = self.client.post(
                path,
                {"file_ids": [self.evidence.id]},
                format="json",
            )
            self.assertEqual(response.status_code, 401)
        self.evidence.refresh_from_db()
        self.assertEqual(self.evidence.status, "Pending")

    def test_tenant_process_confirmed_files_rejected(self):
        self.client.force_authenticate(user=self.tenant)
        response = self.client.post(
            "/api/process/",
            {"file_ids": [self.evidence.id]},
            format="json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()["code"], "staff_required")
        self.evidence.refresh_from_db()
        self.assertEqual(self.evidence.status, "Pending")

    def test_staff_process_confirmed_files_allowed(self):
        self.client.force_authenticate(user=self.staff)
        response = self.client.post(
            "/process/",
            {"file_ids": []},
            format="json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "Processing started")
        self.evidence.refresh_from_db()
        self.assertEqual(self.evidence.status, "Pending")
