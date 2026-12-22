"""Elasticsearch tenant isolation must not rely on non-unique organization display names."""

from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.es_indices import CASE_ARTIFACT_ES_INDICES
from processor.identity_artifacts import get_case_name_for_es
from processor.models import Organization, UserProfile
from processor.views import delete_elasticsearch_case_data


def make_tenant(username: str, org: Organization) -> User:
    user = User.objects.create_user(username=username, password="pass")
    profile, _ = UserProfile.get_or_create_for_user(user)
    profile.organization = org
    profile.save(update_fields=["organization"])
    return user


class CaseNameCollisionTests(TestCase):
    def test_get_case_name_for_es_uses_org_id_when_folder_path_blank(self):
        org = Organization.objects.create(name="SharedCase", folder_path="")
        self.assertEqual(get_case_name_for_es(org), f"org_{org.id}")

    def test_colliding_display_names_get_distinct_es_keys(self):
        org_a = Organization.objects.create(name="SharedCase", folder_path="")
        org_b = Organization.objects.create(name="SharedCase", folder_path="")
        self.assertNotEqual(get_case_name_for_es(org_a), get_case_name_for_es(org_b))

    @patch("processor.search_proxy.elasticsearch_client_from_settings")
    def test_search_dsl_scopes_to_unique_org_case_name(self, mock_factory):
        org_a = Organization.objects.create(name="SharedCase", folder_path="SharedCase_A")
        org_b = Organization.objects.create(name="SharedCase", folder_path="SharedCase_B")
        user_a = make_tenant("tenant_a", org_a)

        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.search.return_value = {
            "hits": {"hits": [], "total": {"value": 0, "relation": "eq"}},
        }

        client = APIClient()
        client.force_authenticate(user=user_a)
        res = client.post(
            "/api/search/dsl",
            {"body": {"query": {"match_all": {}}}},
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        body = mock_es.search.call_args.kwargs["body"]
        filters = body["query"]["bool"]["filter"]
        self.assertIn({"term": {"case_name": "SharedCase_A"}}, filters)
        self.assertNotIn({"term": {"case_name": "SharedCase_B"}}, filters)

    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    def test_delete_organization_uses_es_case_name_not_display_name(self, mock_factory):
        org = Organization.objects.create(name="SharedCase", folder_path="SharedCase_A")
        staff = User.objects.create_user(username="staff_del", password="pass", is_staff=True)
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.indices.exists.return_value = True
        mock_es.delete_by_query.return_value = {"task": "task-1"}

        client = APIClient()
        client.force_authenticate(user=staff)
        res = client.delete(f"/api/organizations/{org.id}/")
        self.assertEqual(res.status_code, 200)

        case_names = []
        for call in mock_es.delete_by_query.call_args_list:
            body = call.kwargs.get("body") or call.args[1]
            case_names.append(body["query"]["term"]["case_name"])
        self.assertTrue(case_names)
        self.assertTrue(all(name == "SharedCase_A" for name in case_names))
        self.assertNotIn("SharedCase", case_names)

    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    def test_delete_organization_blank_folder_path_uses_org_id_es_key(self, mock_factory):
        org = Organization.objects.create(name="Acme Corp", folder_path="")
        staff = User.objects.create_user(username="staff_del2", password="pass", is_staff=True)
        expected = f"org_{org.id}"
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.indices.exists.return_value = True
        mock_es.delete_by_query.return_value = {"task": "task-1"}

        client = APIClient()
        client.force_authenticate(user=staff)
        res = client.delete(f"/api/organizations/{org.id}/")
        self.assertEqual(res.status_code, 200)

        case_names = [
            (call.kwargs.get("body") or call.args[1])["query"]["term"]["case_name"]
            for call in mock_es.delete_by_query.call_args_list
        ]
        self.assertTrue(case_names)
        self.assertTrue(all(name == expected for name in case_names))
        self.assertNotIn("Acme Corp", case_names)

    @patch("processor.parsers.base_parser.elasticsearch_client_from_settings")
    def test_delete_elasticsearch_case_data_targets_extended_index_list(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.indices.exists.return_value = True
        mock_es.delete_by_query.return_value = {"deleted": 0}

        delete_elasticsearch_case_data("contoso")

        indices = [
            call.kwargs.get("index") or call.args[0]
            for call in mock_es.delete_by_query.call_args_list
        ]
        self.assertEqual(set(indices), set(CASE_ARTIFACT_ES_INDICES))
        self.assertIn("detection-findings", indices)
        self.assertIn("network", indices)
