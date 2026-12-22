"""API tests for read-only OCSF field catalog endpoints."""

from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient


class OcsfCatalogApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="catalog_user", password="pass")
        self.client = APIClient()

    def test_list_requires_authentication(self):
        res = self.client.get("/api/ocsf-catalog/")
        self.assertEqual(res.status_code, 401)

    def test_detail_requires_authentication(self):
        res = self.client.get("/api/ocsf-catalog/mft/")
        self.assertEqual(res.status_code, 401)

    def test_list_returns_v1_catalogs(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/ocsf-catalog/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("count", res.data)
        self.assertIn("results", res.data)
        by_type = {row["artifact_type"]: row for row in res.data["results"]}
        for artifact_type in (
            "mft",
            "usnjrnl",
            "shellbags",
            "prefetch",
            "console_history",
            "mplog",
            "ual",
            "evtx",
            "logfile",
            "browser_activity",
            "activities_cache",
        ):
            self.assertIn(artifact_type, by_type)
            self.assertEqual(by_type[artifact_type]["catalog_status"], "ok")
        self.assertEqual(by_type["mft"]["title"], "Master File Table")
        self.assertIn(1001, by_type["mft"]["class_uids"])

    def test_detail_mft_returns_catalog_document(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/ocsf-catalog/mft/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["artifact_type"], "mft")
        self.assertEqual(res.data["ocsf_version"], "1.7.0")
        self.assertTrue(res.data["classes"])
        self.assertTrue(res.data["objects"])
        self.assertTrue(res.data["examples"])
        file_obj = next(obj for obj in res.data["objects"] if obj["name"] == "file")
        paths = {field["path"] for field in file_obj["fields"]}
        self.assertIn("name", paths)
        self.assertIn("path", paths)

    def test_detail_unknown_artifact_returns_404(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.get("/api/ocsf-catalog/not_a_real_type/")
        self.assertEqual(res.status_code, 404)
        self.assertEqual(res.data["code"], "artifact_not_found")
        self.assertEqual(res.data["artifact_type"], "not_a_real_type")

    def test_detail_missing_catalog_returns_503(self):
        self.client.force_authenticate(user=self.user)
        with patch("processor.ocsf_catalog.discover_catalog_paths", return_value=[]):
            res = self.client.get("/api/ocsf-catalog/mft/")
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.data["code"], "catalog_missing")
        self.assertEqual(res.data["artifact_type"], "mft")

    def test_list_marks_missing_when_catalogs_absent(self):
        self.client.force_authenticate(user=self.user)
        with patch("processor.ocsf_catalog.discover_catalog_paths", return_value=[]):
            res = self.client.get("/api/ocsf-catalog/")
        self.assertEqual(res.status_code, 200)
        by_type = {row["artifact_type"]: row for row in res.data["results"]}
        self.assertEqual(by_type["mft"]["catalog_status"], "missing")
        self.assertIn("error", by_type["mft"])

    def test_detail_loads_when_jsonschema_missing(self):
        """API must serve catalogs before an image rebuild installs jsonschema."""
        self.client.force_authenticate(user=self.user)
        with patch("processor.ocsf_catalog._import_jsonschema", return_value=None):
            res = self.client.get("/api/ocsf-catalog/mft/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["artifact_type"], "mft")
        self.assertTrue(res.data["objects"])
