"""Tests for firewall inventory aggregation and API."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from processor.firewall_inventory import (
    build_firewall_inventory,
    dedupe_firewall_rules,
    es_wildcard_literal,
    resolve_case_names_for_es,
    wildcard_key_path_suffix,
)
from processor.models import Organization, System

User = get_user_model()

SAMPLE_DATA = (
    "v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|"
    "App=C:\\ProgramData\\ExampleRMM\\agent.exe|Name=ExampleRMM|"
)


class EsWildcardEscapeTest(TestCase):
    def test_backslash_doubled_for_elasticsearch_wildcard(self):
        # ES consumes one \\ as escape; stored registry paths need \\\\ in the pattern.
        self.assertEqual(
            es_wildcard_literal(r"Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"),
            r"Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
        )
        clause = wildcard_key_path_suffix(
            r"Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        )
        pattern = clause["wildcard"]["key_path"]
        self.assertTrue(pattern.startswith("*"))
        self.assertIn(r"\\", pattern)
        # Must NOT be the broken single-backslash form that matches 0 docs.
        self.assertNotEqual(
            pattern,
            r"*Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        )


class DedupeFirewallRulesTest(TestCase):
    def test_prefers_selected_control_set(self):
        hits = [
            {
                "key_path": (
                    "ControlSet002\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA,
                "@timestamp": "2024-11-08T16:00:00Z",
            },
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA.replace("ExampleRMM", "ExampleRMM-CS1"),
                "@timestamp": "2024-11-07T16:00:00Z",
            },
        ]
        rules, truncated = dedupe_firewall_rules(hits, "ControlSet001")
        self.assertFalse(truncated)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["control_set"], "ControlSet001")
        self.assertEqual(rules[0]["name"], "ExampleRMM-CS1")

    def test_accepts_defaults_firewall_rules_path(self):
        hits = [
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Defaults\\FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA,
                "@timestamp": "2024-11-08T16:00:00Z",
            }
        ]
        rules, _ = dedupe_firewall_rules(hits, "ControlSet001")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["name"], "ExampleRMM")

    def test_third_party_rules_sort_before_os_stock(self):
        stock = (
            "v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Private|"
            "App=%SystemRoot%\\system32\\svchost.exe|"
            "Name=@FirewallAPI.dll,-28502|"
        )
        anydesk = (
            "v2.29|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Private|"
            "App=C:\\ProgramData\\AnyDesk\\AnyDesk.exe|Name=AnyDesk|"
        )
        hits = [
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{11111111-1111-1111-1111-111111111111}",
                "data": stock,
                "@timestamp": "2024-11-08T16:00:00Z",
            },
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{22222222-2222-2222-2222-222222222222}",
                "data": anydesk,
                "@timestamp": "2024-11-08T16:00:00Z",
            },
        ]
        rules, _ = dedupe_firewall_rules(hits, "ControlSet001")
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0]["name"], "AnyDesk")

    def test_scopes_to_preferred_control_set_only(self):
        hits = [
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA,
                "@timestamp": "2024-11-08T16:00:00Z",
            },
            {
                "key_path": (
                    "ControlSet002\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA.replace("ExampleRMM", "LegacyRMM"),
                "@timestamp": "2024-11-08T16:00:00Z",
            },
        ]
        rules, _ = dedupe_firewall_rules(hits, "ControlSet001")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["name"], "ExampleRMM")

    def test_empty_when_preferred_control_set_has_no_rules(self):
        """Current=ControlSet002 but only ControlSet001 ingested → show nothing, not stale CS1."""
        hits = [
            {
                "key_path": (
                    "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                    "FirewallPolicy\\FirewallRules"
                ),
                "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "data": SAMPLE_DATA,
                "@timestamp": "2024-11-08T16:00:00Z",
            },
        ]
        rules, _ = dedupe_firewall_rules(hits, "ControlSet002")
        self.assertEqual(rules, [])


class BuildFirewallInventoryTest(TestCase):
    def test_aggregates_rules_profiles_and_changes(self):
        es = MagicMock()

        def search_side_effect(*, index, body, **_kwargs):
            if index == "registry":
                # Select Current / rules / profiles distinguished by query
                filters = body.get("query", {}).get("bool", {}).get("filter", [])
                filter_blob = str(filters)
                if "Current" in filter_blob and "Select" in filter_blob:
                    return {
                        "hits": {
                            "hits": [
                                {
                                    "_source": {
                                        "key_path": "Select",
                                        "value_name": "Current",
                                        "data": "1",
                                    }
                                }
                            ]
                        }
                    }
                if "FirewallRules" in filter_blob:
                    return {
                        "hits": {
                            "hits": [
                                {
                                    "_source": {
                                        "key_path": (
                                            "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                                            "FirewallPolicy\\FirewallRules"
                                        ),
                                        "value_name": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                                        "data": SAMPLE_DATA,
                                        "@timestamp": "2024-11-08T16:00:00Z",
                                    }
                                }
                            ]
                        }
                    }
                # profiles
                return {
                    "hits": {
                        "hits": [
                            {
                                "_source": {
                                    "key_path": (
                                        "ControlSet001\\Services\\SharedAccess\\Parameters\\"
                                        "FirewallPolicy\\PrivateProfile"
                                    ),
                                    "value_name": "EnableFirewall",
                                    "data": "1",
                                }
                            }
                        ]
                    }
                }
            # evtx
            return {
                "hits": {
                    "hits": [
                        {
                            "_source": {
                                "time": 1731084000000,
                                "@timestamp": "2024-11-08T16:40:00Z",
                                "message": "Windows Firewall rule added: ExampleRMM",
                                "metadata": {"event_code": "4946"},
                                "unmapped": {
                                    "event_id": 4946,
                                    "firewall_change_activity": "create",
                                    "firewall_rule_name": "ExampleRMM",
                                    "firewall_rule_id": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                                    "firewall_profile": "Private",
                                },
                                "actor": {"user": {"name": "alice", "domain": "contoso"}},
                            }
                        }
                    ]
                }
            }

        es.search.side_effect = search_side_effect
        payload = build_firewall_inventory(es, "Acme", "WS-01")
        self.assertEqual(payload["meta"]["total"], 1)
        self.assertIn("registry", payload["meta"]["sources"])
        self.assertIn("evtx", payload["meta"]["sources"])
        self.assertEqual(payload["rules"][0]["name"], "ExampleRMM")
        self.assertEqual(payload["recent_changes"][0]["event_id"], 4946)
        private = next(p for p in payload["profiles"] if p["name"] == "Private")
        self.assertTrue(private["enabled"])


class ResolveCaseNamesForEsTest(TestCase):
    def test_uses_unique_folder_path_not_display_name(self):
        org = Organization.objects.create(name="SharedCase", folder_path="SharedCase_B")
        self.assertEqual(resolve_case_names_for_es(org), ["SharedCase_B"])
        self.assertNotIn("SharedCase", resolve_case_names_for_es(org))


class SystemFirewallRulesApiTest(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.system = System.objects.create(
            name="WS-01", organization=self.org, folder_path="WS-01", os="Windows"
        )
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    @patch("processor.views_firewall.check_system_access", return_value=None)
    @patch("processor.views_firewall.get_es_client")
    def test_get_firewall_rules_ok(self, mock_es_client, _mock_access):
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": []}}
        mock_es_client.return_value = es
        resp = self.client.get(f"/api/systems/{self.system.id}/firewall-rules/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("rules", resp.data)
        self.assertIn("recent_changes", resp.data)
        self.assertIn("profiles", resp.data)
        self.assertIn("meta", resp.data)

    @patch("processor.views_firewall.check_system_access", return_value=None)
    @patch("processor.views_firewall.get_es_client")
    def test_firewall_es_query_scopes_to_unique_case_name(self, mock_es_client, _mock_access):
        """Display name must not widen ES scope when folder_path differs (cross-tenant leak)."""
        org_a = Organization.objects.create(name="SharedCase", folder_path="SharedCase_A")
        org_b = Organization.objects.create(name="SharedCase", folder_path="SharedCase_B")
        system_b = System.objects.create(
            name="WS-B", organization=org_b, folder_path="WS-B", os="Windows"
        )

        es = MagicMock()
        es.search.return_value = {"hits": {"hits": []}}
        mock_es_client.return_value = es

        client = APIClient()
        client.force_authenticate(user=self.user)
        resp = client.get(f"/api/systems/{system_b.id}/firewall-rules/")
        self.assertEqual(resp.status_code, 200)

        case_name_terms: list[str] = []
        for call in es.search.call_args_list:
            body = call.kwargs.get("body")
            if body is None and len(call.args) >= 2:
                body = call.args[1]
            body = body or {}
            filters = body.get("query", {}).get("bool", {}).get("filter", [])
            for clause in filters:
                if "term" in clause and "case_name" in clause["term"]:
                    case_name_terms.append(clause["term"]["case_name"])
                if "terms" in clause and "case_name" in clause["terms"]:
                    case_name_terms.extend(clause["terms"]["case_name"])

        self.assertIn("SharedCase_B", case_name_terms)
        self.assertNotIn("SharedCase", case_name_terms)
        self.assertNotIn("SharedCase_A", case_name_terms)
        # Sanity: org A's folder_path must not appear in org B's queries.
        self.assertNotEqual(org_a.folder_path, org_b.folder_path)
