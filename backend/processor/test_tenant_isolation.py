"""Cross-tenant API denial integration tests."""

import tempfile
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from processor.falcon_crypto import encrypt_secret
from processor.models import (
    CompressedFile,
    Organization,
    OrganizationFalconIntegration,
    OrganizationStorageBackend,
    System,
    UserProfile,
)


def make_tenant(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class TenantIsolationApiTests(TestCase):
    def setUp(self):
        self.org_a = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user_a = make_tenant("tenant_a", self.org_a)
        self.user_b = make_tenant("tenant_b", self.org_b)
        self.staff = User.objects.create_user(username="staff_user", password="pass", is_staff=True)
        self.unassigned = User.objects.create_user(username="unassigned", password="pass")
        self.system_b = System.objects.create(
            organization=self.org_b,
            name="System B",
            folder_path="System_B",
        )
        self.client = APIClient()

    def test_cross_tenant_org_detail_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/organizations/{self.org_b.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")

    def test_tenant_org_list_returns_only_own_org(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get("/api/organizations/")
        self.assertEqual(res.status_code, 200)
        ids = {item["id"] for item in res.json()}
        self.assertEqual(ids, {self.org_a.id})

    def test_staff_org_list_returns_all_orgs(self):
        self.client.force_authenticate(user=self.staff)
        res = self.client.get("/api/organizations/")
        self.assertEqual(res.status_code, 200)
        ids = {item["id"] for item in res.json()}
        self.assertEqual(ids, {self.org_a.id, self.org_b.id})

    def test_unassigned_user_denied_org_scoped_apis(self):
        self.client.force_authenticate(user=self.unassigned)
        res = self.client.get(f"/api/organizations/{self.org_a.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_unassigned")

        storage_res = self.client.get(f"/api/organizations/{self.org_a.id}/storage/")
        self.assertEqual(storage_res.status_code, 403)

    def test_cross_tenant_system_detail_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/systems/{self.system_b.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "system_forbidden")

    def test_cross_tenant_storage_returns_403(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/organizations/{self.org_b.id}/storage/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")

    @override_settings(MEDIA_ROOT=tempfile.mkdtemp())
    def test_cross_tenant_upload_denied_without_write(self):
        self.client.force_authenticate(user=self.user_a)
        upload = SimpleUploadedFile("evidence.zip", b"zip-bytes", content_type="application/zip")
        res = self.client.post(
            f"/api/systems/{self.system_b.id}/upload/",
            {"file": upload},
            format="multipart",
        )
        self.assertEqual(res.status_code, 403)
        from processor.models import CompressedFile

        self.assertFalse(CompressedFile.objects.filter(system=self.system_b).exists())

    def test_tenant_cannot_create_organization_via_api(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/organizations/",
            {"name": "Rogue Org"},
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")

    def test_unauthenticated_delete_case_denied(self):
        res = self.client.post(f"/delete_case/{self.org_b.id}/")
        self.assertIn(res.status_code, (401, 403))
        self.assertTrue(Organization.objects.filter(id=self.org_b.id).exists())

    def test_non_staff_delete_case_denied(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(f"/delete_case/{self.org_b.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")
        self.assertTrue(Organization.objects.filter(id=self.org_b.id).exists())

    def test_tenant_cannot_mutate_global_file_scanner_config(self):
        self.client.force_authenticate(user=self.user_a)
        yaml_res = self.client.post(
            "/api/file-scanners/update_yaml/",
            {"filename": "registry.yaml", "content": "name: registry\n"},
            format="json",
        )
        self.assertEqual(yaml_res.status_code, 403)

        create_res = self.client.post(
            "/api/file-scanners/",
            {
                "name": "rogue",
                "description": "rogue scanner",
                "scan_type": "filename",
                "pattern": "*",
                "file_type": "registry",
                "parser": "registry",
            },
            format="json",
        )
        self.assertEqual(create_res.status_code, 403)

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_injects_tenant_case_name(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.search.return_value = {
            "hits": {"hits": [], "total": {"value": 0, "relation": "eq"}},
        }

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = mock_es.search.call_args.kwargs["body"]
        filters = body["query"]["bool"]["filter"]
        self.assertIn({"term": {"case_name": "Org_A"}}, filters)

    def test_inject_case_name_filter_preserves_should_only_bool_semantics(self):
        from processor.tenant_es import inject_case_name_filter

        raw = {
            "query": {
                "bool": {
                    "should": [{"term": {"tags": "m"}}, {"term": {"tags": "s"}}],
                }
            }
        }
        scoped = inject_case_name_filter(raw, ["Org_A"])
        outer_bool = scoped["query"]["bool"]
        self.assertEqual(outer_bool["filter"], [{"term": {"case_name": "Org_A"}}])
        self.assertEqual(outer_bool["must"], [raw["query"]])

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_rejects_foreign_case_name_in_body(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"query": {"bool": {"must": [{"term": {"case_name": "Org_B"}}]}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        mock_es.search.assert_not_called()

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_rejects_global_aggregation_for_tenant(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {
                "body": {
                    "size": 0,
                    "aggs": {
                        "all_docs": {
                            "global": {},
                            "aggs": {
                                "foreign": {
                                    "filter": {"term": {"case_name": "Org_B"}},
                                    "aggs": {
                                        "sample": {
                                            "top_hits": {"size": 1, "_source": ["case_name"]}
                                        }
                                    },
                                }
                            },
                        }
                    },
                }
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")
        mock_es.search.assert_not_called()

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_rejects_foreign_case_name_in_aggs(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {
                "body": {
                    "size": 0,
                    "aggs": {
                        "foreign": {
                            "filter": {"term": {"case_name": "Org_B"}},
                            "aggs": {"count": {"value_count": {"field": "case_name"}}},
                        }
                    },
                }
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        mock_es.search.assert_not_called()

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_rejects_foreign_case_name_terms_in_filter_agg(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {
                "body": {
                    "size": 0,
                    "aggs": {
                        "foreign": {
                            "filter": {"terms": {"case_name": ["Org_B"]}},
                            "aggs": {"sample": {"top_hits": {"size": 1, "_source": ["case_name"]}}},
                        }
                    },
                }
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        mock_es.search.assert_not_called()

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_rejects_foreign_case_name_match_in_filter_agg(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            "/api/search/dsl",
            {
                "body": {
                    "size": 0,
                    "aggs": {
                        "foreign": {
                            "filter": {"match": {"case_name": "Org_B"}},
                            "aggs": {"sample": {"top_hits": {"size": 1, "_source": ["case_name"]}}},
                        }
                    },
                }
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        mock_es.search.assert_not_called()

    def test_legacy_create_system_requires_org_access(self):
        res = self.client.post(
            f"/api/case/{self.org_b.id}/create_system/",
            {"name": "Injected System"},
        )
        self.assertIn(res.status_code, (401, 403))

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/case/{self.org_b.id}/create_system/",
            {"name": "Injected System"},
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")
        self.assertFalse(System.objects.filter(name="Injected System").exists())

        self.client.force_authenticate(user=self.user_b)
        res = self.client.post(
            f"/api/case/{self.org_b.id}/create_system/",
            {"name": "Legit System"},
            HTTP_X_REQUESTED_WITH="XMLHttpRequest",
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(
            System.objects.filter(name="Legit System", organization=self.org_b).exists()
        )

    def test_debug_cases_requires_staff(self):
        res = self.client.get("/api/debug/cases/")
        self.assertIn(res.status_code, (401, 403))

        self.client.force_authenticate(user=self.user_a)
        res = self.client.get("/api/debug/cases/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")

        self.client.force_authenticate(user=self.staff)
        res = self.client.get("/api/debug/cases/")
        self.assertEqual(res.status_code, 200)
        ids = {item["id"] for item in res.json()}
        self.assertEqual(ids, {self.org_a.id, self.org_b.id})

    def test_check_repo_updates_requires_staff(self):
        res = self.client.get("/api/detections/check-updates/")
        self.assertIn(res.status_code, (401, 403))

        self.client.force_authenticate(user=self.user_a)
        res = self.client.get("/api/detections/check-updates/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")

        self.client.force_authenticate(user=self.staff)
        with patch("processor.views.requests.get") as mock_get:
            mock_get.return_value = MagicMock(ok=False)
            res = self.client.get("/api/detections/check-updates/")
        self.assertEqual(res.status_code, 200)

    def test_legacy_case_detail_requires_org_access(self):
        res = self.client.get(f"/api/case/{self.org_b.id}/")
        self.assertEqual(res.status_code, 401)

        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/case/{self.org_b.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")

        self.client.force_authenticate(user=self.unassigned)
        res = self.client.get(f"/case/{self.org_b.id}/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_unassigned")

        self.client.force_authenticate(user=self.user_b)
        res = self.client.get(f"/api/case/{self.org_b.id}/")
        self.assertEqual(res.status_code, 200)

        self.client.force_authenticate(user=self.staff)
        res = self.client.get(f"/case/{self.org_a.id}/")
        self.assertEqual(res.status_code, 200)

    def _zip_upload(self, name="evidence.zip"):
        import io
        import zipfile

        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("hello.txt", "hi")
        return SimpleUploadedFile(name, payload.getvalue(), content_type="application/zip")

    @override_settings(MEDIA_ROOT=tempfile.mkdtemp())
    def test_legacy_upload_evidence_requires_org_access(self):
        res = self.client.post(
            f"/api/case/{self.org_b.id}/upload/",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 401)
        self.assertFalse(CompressedFile.objects.exists())

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/case/{self.org_b.id}/upload/",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_forbidden")
        self.assertFalse(CompressedFile.objects.exists())

        system_b_upload = System.objects.create(
            organization=self.org_b,
            name="Upload Host",
            folder_path="Upload_Host",
        )
        self.client.force_authenticate(user=self.user_b)
        res = self.client.post(
            f"/api/case/{self.org_b.id}/upload/?system_id={system_b_upload.id}",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 200, res.content)
        self.assertTrue(res.json()["success"], res.json())
        self.assertTrue(CompressedFile.objects.filter(organization=self.org_b).exists())
        self.assertFalse(CompressedFile.objects.exclude(organization=self.org_b).exists())

    @override_settings(MEDIA_ROOT=tempfile.mkdtemp())
    def test_legacy_upload_evidence_system_requires_system_access(self):
        system_a = System.objects.create(
            organization=self.org_a,
            name="System A",
            folder_path="System_A",
        )

        res = self.client.post(
            f"/api/system/{self.system_b.id}/upload/",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 401)
        self.assertFalse(CompressedFile.objects.exists())

        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/system/{self.system_b.id}/upload/",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "system_forbidden")
        self.assertFalse(CompressedFile.objects.filter(system=self.system_b).exists())

        res = self.client.post(
            f"/api/system/{system_a.id}/upload/",
            {"file": self._zip_upload()},
            format="multipart",
        )
        self.assertEqual(res.status_code, 200, res.content)
        body = res.json()
        self.assertTrue(body["success"], body)
        saved = CompressedFile.objects.get(system=system_a)
        self.assertEqual(saved.organization_id, self.org_a.id)
        self.assertEqual(saved.status, "Extracted")

    @patch("processor.views.get_es_client")
    def test_legacy_search_view_requires_auth_and_tenant_scope(self, mock_get_es):
        mock_es = MagicMock()
        mock_get_es.return_value = mock_es
        mock_es.search.return_value = {"hits": {"hits": []}}

        for path in ("/search/", "/api/search/"):
            mock_es.search.reset_mock()
            res = self.client.get(path, {"q": "contoso"})
            self.assertEqual(res.status_code, 401)
            mock_es.search.assert_not_called()

        self.client.force_authenticate(user=self.unassigned)
        res = self.client.get("/api/search/", {"q": "contoso"})
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "organization_unassigned")
        mock_es.search.assert_not_called()

        self.client.force_authenticate(user=self.user_a)
        res = self.client.get("/search/", {"q": "contoso"})
        self.assertEqual(res.status_code, 200)
        body = mock_es.search.call_args.kwargs["body"]
        self.assertIn({"term": {"case_name": "Org_A"}}, body["query"]["bool"]["filter"])
        self.assertNotIn({"term": {"case_name": "Org_B"}}, body["query"]["bool"]["filter"])

        mock_es.search.reset_mock()
        self.client.force_authenticate(user=self.staff)
        res = self.client.get("/api/search/", {"q": "contoso"})
        self.assertEqual(res.status_code, 200)
        staff_body = mock_es.search.call_args.kwargs["body"]
        self.assertNotIn("must", staff_body["query"]["bool"])


class FalconIntegrationMutationGuardTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Shared Org", folder_path="Shared_Org")
        self.member_b = make_tenant("member_b", self.org)
        self.client = APIClient()

    def test_tenant_cannot_delete_saved_falcon_integration(self):
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_base_url="https://api.crowdstrike.com",
            client_id="cid",
            client_secret_encrypted=encrypt_secret("stored-secret"),
        )
        self.client.force_authenticate(user=self.member_b)
        res = self.client.delete(f"/api/organizations/{self.org.id}/integrations/crowdstrike/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")
        self.assertTrue(
            OrganizationFalconIntegration.objects.filter(organization=self.org).exists()
        )


class OrgIntegrationMutationGuardTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Shared Org", folder_path="Shared_Org")
        self.member_a = make_tenant("member_a", self.org)
        self.member_b = make_tenant("member_b", self.org)
        self.staff = User.objects.create_user(
            username="staff_guard", password="pass", is_staff=True
        )
        self.client = APIClient()

    def test_tenant_cannot_delete_existing_storage_backend(self):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "victim-bucket"},
            credentials_encrypted="enc",
            verified_at=timezone.now(),
        )
        self.client.force_authenticate(user=self.member_b)
        res = self.client.delete(f"/api/organizations/{self.org.id}/storage/")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")
        self.assertTrue(OrganizationStorageBackend.objects.filter(organization=self.org).exists())

    @patch("processor.views_storage.test_cloud_bucket_roles", return_value=(True, "ok"))
    def test_tenant_cannot_replace_existing_storage_backend(self, _mock_test):
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider="aws_s3",
            config={"region": "us-east-1", "bucket": "victim-bucket"},
            credentials_encrypted="enc",
            verified_at=timezone.now(),
        )
        self.client.force_authenticate(user=self.member_b)
        res = self.client.put(
            f"/api/organizations/{self.org.id}/storage/",
            {
                "provider": "aws_s3",
                "config": {"region": "us-east-1", "bucket": "evil-bucket"},
                "credentials": {"access_key_id": "A", "secret_access_key": "B"},
            },
            format="json",
        )
        self.assertEqual(res.status_code, 403)
        self.assertEqual(res.json()["code"], "staff_required")
        backend = OrganizationStorageBackend.objects.get(organization=self.org)
        self.assertEqual(backend.config["bucket"], "victim-bucket")
