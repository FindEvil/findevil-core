"""Tests for authenticated Elasticsearch proxy endpoints."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import Organization, UserProfile


class SearchDslProxyTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Proxy Org", folder_path="Proxy_Org")
        self.foreign_org = Organization.objects.create(
            name="Foreign Org", folder_path="Foreign_Org"
        )
        self.user = User.objects.create_user(
            username="proxytest", password="testpass123", is_staff=True
        )
        self.client = APIClient()

    def test_dsl_requires_auth(self):
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 401)

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_dsl_authenticated_returns_es_payload(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.search.return_value = {
            "hits": {"hits": [], "total": {"value": 0, "relation": "eq"}},
        }

        self.client.force_authenticate(user=self.user)
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["hits"]["total"]["value"], 0)
        mock_es.search.assert_called_once()
        call_kw = mock_es.search.call_args.kwargs
        self.assertIn("body", call_kw)
        self.assertIn("params", call_kw)
        self.assertEqual(call_kw["params"].get("ignore_unavailable"), "true")
        self.assertEqual(call_kw["params"].get("allow_no_indices"), "true")

    def test_dsl_rejects_missing_body(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post("/api/search/dsl", {}, format="json")
        self.assertEqual(res.status_code, 400)

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_dsl_tenant_injects_case_name(self, mock_factory):
        tenant = User.objects.create_user(username="tenant", password="testpass123")
        profile, _ = UserProfile.get_or_create_for_user(tenant)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.search.return_value = {
            "hits": {"hits": [], "total": {"value": 0, "relation": "eq"}},
        }

        self.client.force_authenticate(user=tenant)
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = mock_es.search.call_args.kwargs["body"]
        self.assertIn({"term": {"case_name": "Proxy_Org"}}, body["query"]["bool"]["filter"])

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_update_tenant_cannot_change_case_name(self, mock_factory):
        tenant = User.objects.create_user(username="tenant-update", password="testpass123")
        profile, _ = UserProfile.get_or_create_for_user(tenant)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.get.return_value = {"_source": {"case_name": "Proxy_Org"}}

        self.client.force_authenticate(user=tenant)
        res = self.client.post(
            "/api/search/update",
            {
                "index": "evtx",
                "id": "owned-doc",
                "doc": {"case_name": "Foreign_Org", "tags": ["forged"]},
            },
            format="json",
        )

        self.assertEqual(res.status_code, 403)
        mock_es.get.assert_not_called()
        mock_es.update.assert_not_called()

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_update_tenant_can_patch_owned_non_scoping_fields(self, mock_factory):
        tenant = User.objects.create_user(username="tenant-tags", password="testpass123")
        profile, _ = UserProfile.get_or_create_for_user(tenant)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.get.return_value = {"_source": {"case_name": "Proxy_Org"}}
        mock_es.update.return_value = {"result": "updated"}
        # Missing tags mapping → search_update should PUT keyword mapping first.
        mock_es.indices.get_mapping.return_value = {
            "evtx": {"mappings": {"properties": {"case_name": {"type": "keyword"}}}}
        }

        self.client.force_authenticate(user=tenant)
        res = self.client.post(
            "/api/search/update",
            {
                "index": "evtx",
                "id": "owned-doc",
                "doc": {"tags": ["reviewed"]},
            },
            format="json",
        )

        self.assertEqual(res.status_code, 200)
        mock_es.get.assert_called_once()
        mock_es.indices.put_mapping.assert_called_once()
        mock_es.update.assert_called_once()
        update_kwargs = mock_es.update.call_args.kwargs
        self.assertEqual(update_kwargs.get("params", {}).get("refresh"), "true")

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_update_tenant_cannot_patch_forensic_fields(self, mock_factory):
        tenant = User.objects.create_user(username="tenant-forensic", password="testpass123")
        profile, _ = UserProfile.get_or_create_for_user(tenant)
        profile.organization = self.org
        profile.save(update_fields=["organization"])
        mock_es = MagicMock()
        mock_factory.return_value = mock_es

        self.client.force_authenticate(user=tenant)
        res = self.client.post(
            "/api/search/update",
            {
                "index": "evtx",
                "id": "owned-doc",
                "doc": {"hostname": "attacker-controlled", "tags": ["reviewed"]},
            },
            format="json",
        )

        self.assertEqual(res.status_code, 403)
        mock_es.get.assert_not_called()
        mock_es.update.assert_not_called()


class SearchProxyLimitTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Limit Org", folder_path="Limit_Org")
        self.user = User.objects.create_user(
            username="limitstaff", password="testpass123", is_staff=True
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_dsl_rejects_oversized_page(self):
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"size": 500, "query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("200", res.json()["error"])

    def test_dsl_rejects_deep_from(self):
        res = self.client.post(
            "/api/search/dsl",
            {"body": {"from": 9900, "size": 200, "query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("search_after", res.json()["error"])

    def test_dsl_rejects_large_terms_agg(self):
        res = self.client.post(
            "/api/search/dsl",
            {
                "body": {
                    "size": 0,
                    "aggs": {
                        "users": {"terms": {"field": "actor.user.name.keyword", "size": 10000}}
                    },
                }
            },
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Aggregation size", res.json()["error"])

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_esql_adds_limit_and_rejects_a_larger_one(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.transport.perform_request.return_value = {"columns": [], "values": []}
        res = self.client.post(
            "/api/search/esql",
            {"query": 'FROM evtx | WHERE case_name == "contoso"'},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        sent = mock_es.transport.perform_request.call_args.kwargs["body"]["query"]
        self.assertIn("LIMIT 200", sent)

        res = self.client.post(
            "/api/search/esql",
            {"query": "FROM evtx | LIMIT 5000"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("LIMIT", res.json()["error"])
