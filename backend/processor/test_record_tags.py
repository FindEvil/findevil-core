"""Tests for Postgres RecordTag model, APIs, timeline digest, backfill, and deterministic _id."""

from __future__ import annotations

import io
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.core.management import call_command
from django.db import IntegrityError
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from enterprise.investigation_assistant.incident_timeline_digest import search_malicious_suspicious
from processor.models import Organization, RecordTag, UserProfile
from processor.parsers.document_id import ensure_deterministic_action_id
from processor.views_record_tags import record_tag_key


class DeterministicActionIdTests(SimpleTestCase):
    def test_assigns_stable_id_when_missing_and_ignores_tags_or_search_blob(self):
        base = {
            "_index": "usnjrnl",
            "_source": {
                "case_name": "contoso",
                "system_name": "WS-01",
                "file": {"name": "evil.exe", "path": "evil.exe"},
                "time": 1735689600000,
                "search_blob": "v1",
                "tags": ["m"],
            },
        }
        reparse = {
            "_index": "usnjrnl",
            "_source": {
                "case_name": "contoso",
                "system_name": "WS-01",
                "file": {"name": "evil.exe", "path": "evil.exe"},
                "time": 1735689600000,
                "search_blob": "v2",
                "tags": [],
            },
        }
        ensure_deterministic_action_id(base)
        ensure_deterministic_action_id(reparse)
        self.assertTrue(base["_id"])
        self.assertEqual(base["_id"], reparse["_id"])
        self.assertEqual(len(base["_id"]), 64)

    def test_preserves_existing_explicit_id(self):
        action = {"_index": "evtx", "_id": "explicit-123", "_source": {"a": 1}}
        ensure_deterministic_action_id(action)
        self.assertEqual(action["_id"], "explicit-123")


class RecordTagApiTests(TestCase):
    def setUp(self) -> None:
        self.org_a = Organization.objects.create(name="Org A", folder_path="Org_A")
        self.org_b = Organization.objects.create(name="Org B", folder_path="Org_B")
        self.user_a = User.objects.create_user(username="tag_user_a", password="pass")
        prof_a, _ = UserProfile.get_or_create_for_user(self.user_a)
        prof_a.organization = self.org_a
        prof_a.save(update_fields=["organization"])

        self.user_b = User.objects.create_user(username="tag_user_b", password="pass")
        prof_b, _ = UserProfile.get_or_create_for_user(self.user_b)
        prof_b.organization = self.org_b
        prof_b.save(update_fields=["organization"])

        self.client = APIClient()

    def test_unique_constraint_enforced(self):
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="doc-1",
            tag=RecordTag.TAG_MALICIOUS,
        )
        with self.assertRaises(IntegrityError):
            RecordTag.objects.create(
                organization=self.org_a,
                es_index="evtx",
                es_doc_id="doc-1",
                tag=RecordTag.TAG_SUSPICIOUS,
            )

    def test_bulk_upsert_lookup_overwrite_and_untag(self):
        self.client.force_authenticate(user=self.user_a)
        res = self.client.post(
            f"/api/organizations/{self.org_a.id}/record-tags/bulk/",
            {
                "updates": [
                    {
                        "es_index": "evtx-v2",
                        "es_doc_id": "doc/1",
                        "tag": "m",
                        "event_timestamp": "2026-01-01T10:00:00Z",
                        "system_name": "WS-01",
                    },
                    {
                        "es_index": "mft",
                        "es_doc_id": "doc-2",
                        "tag": "g",
                        "event_timestamp": "2026-01-01T11:00:00Z",
                        "system_name": "WS-02",
                    },
                ]
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json(), {"updated": 2, "deleted": 0})

        lookup_res = self.client.post(
            f"/api/organizations/{self.org_a.id}/record-tags/lookup/",
            {
                "records": [
                    {"es_index": "evtx-v2", "es_doc_id": "doc/1"},
                    {"es_index": "mft", "es_doc_id": "doc-2"},
                    {"es_index": "mft", "es_doc_id": "missing"},
                ]
            },
            format="json",
        )
        self.assertEqual(lookup_res.status_code, 200)
        tags_map = lookup_res.json()["tags"]
        self.assertEqual(tags_map[record_tag_key("evtx-v2", "doc/1")], ["m"])
        self.assertEqual(tags_map[record_tag_key("mft", "doc-2")], ["g"])
        self.assertNotIn(record_tag_key("mft", "missing"), tags_map)

        # Overwrite m -> s and clear g -> null
        res2 = self.client.post(
            f"/api/organizations/{self.org_a.id}/record-tags/bulk/",
            {
                "updates": [
                    {"es_index": "evtx-v2", "es_doc_id": "doc/1", "tag": "s"},
                    {"es_index": "mft", "es_doc_id": "doc-2", "tag": None},
                ]
            },
            format="json",
        )
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(res2.json(), {"updated": 1, "deleted": 1})
        self.assertEqual(
            RecordTag.objects.get(organization=self.org_a, es_doc_id="doc/1").tag,
            "s",
        )
        self.assertFalse(
            RecordTag.objects.filter(organization=self.org_a, es_doc_id="doc-2").exists()
        )

    def test_cross_org_denied_and_validation_enforced(self):
        self.client.force_authenticate(user=self.user_b)
        res = self.client.post(
            f"/api/organizations/{self.org_a.id}/record-tags/bulk/",
            {"updates": [{"es_index": "evtx", "es_doc_id": "d1", "tag": "m"}]},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

        self.client.force_authenticate(user=self.user_a)
        bad_tag = self.client.post(
            f"/api/organizations/{self.org_a.id}/record-tags/bulk/",
            {"updates": [{"es_index": "evtx", "es_doc_id": "d1", "tag": "bad"}]},
            format="json",
        )
        self.assertEqual(bad_tag.status_code, 400)

    @patch("processor.views_record_tags.elasticsearch_client_from_settings")
    def test_timeline_hydrates_from_postgres_and_enforces_case_name(self, mock_factory):
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="owned-1",
            tag="m",
            system_name="WS-01",
        )
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="foreign-2",
            tag="s",
            system_name="WS-99",
        )
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.mget.return_value = {
            "docs": [
                {
                    "_index": "evtx",
                    "_id": "owned-1",
                    "found": True,
                    "_source": {
                        "case_name": "Org_A",
                        "system_name": "WS-01",
                        "@timestamp": "2026-01-01T10:00:00Z",
                    },
                },
                {
                    "_index": "evtx",
                    "_id": "foreign-2",
                    "found": True,
                    "_source": {
                        "case_name": "Org_B",
                        "system_name": "WS-99",
                        "@timestamp": "2026-01-01T09:00:00Z",
                    },
                },
            ]
        }

        self.client.force_authenticate(user=self.user_a)
        res = self.client.get(f"/api/organizations/{self.org_a.id}/record-tags/timeline/")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["has_postgres_tags"])
        self.assertEqual(data["source"], "postgres")
        self.assertEqual(len(data["hits"]), 1)
        self.assertEqual(data["hits"][0]["_id"], "owned-1")
        self.assertEqual(data["hits"][0]["_source"]["tags"], ["m"])

    @patch(
        "enterprise.investigation_assistant.incident_timeline_digest.elasticsearch_client_from_settings"
    )
    def test_digest_prefers_postgres_record_tags(self, mock_factory):
        RecordTag.objects.create(
            organization=self.org_a,
            es_index="evtx",
            es_doc_id="d1",
            tag="m",
            system_name="WS-01",
        )
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.mget.return_value = {
            "docs": [
                {
                    "_index": "evtx",
                    "_id": "d1",
                    "found": True,
                    "_source": {
                        "case_name": "Org_A",
                        "system_name": "WS-01",
                        "@timestamp": "2026-01-01T10:00:00Z",
                        "activity_name": "Process Create",
                    },
                }
            ]
        }

        digest = search_malicious_suspicious(self.org_a)
        mock_es.search.assert_not_called()
        self.assertEqual(digest["total"], 1)
        self.assertEqual(digest["host_counts"], {"WS-01": 1})
        self.assertEqual(digest["rows"][0]["tag"], "m")

    @patch("processor.management.commands.backfill_record_tags.elasticsearch_client_from_settings")
    def test_backfill_command_imports_es_tags_idempotently(self, mock_factory):
        mock_es = MagicMock()
        mock_factory.return_value = mock_es
        mock_es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_index": "evtx",
                        "_id": "legacy-1",
                        "_source": {
                            "case_name": "Org_A",
                            "system_name": "WS-01",
                            "@timestamp": "2026-01-01T08:00:00Z",
                            "tags": ["s"],
                        },
                        "sort": [1767254400000, 1],
                    }
                ]
            }
        }

        out_dry = io.StringIO()
        call_command("backfill_record_tags", "--dry-run", stdout=out_dry)
        self.assertIn("[DRY-RUN] scanned=1 upserted=1", out_dry.getvalue())
        self.assertEqual(RecordTag.objects.count(), 0)

        out_apply = io.StringIO()
        call_command("backfill_record_tags", stdout=out_apply)
        self.assertIn("[APPLIED] scanned=1 upserted=1", out_apply.getvalue())
        self.assertEqual(RecordTag.objects.count(), 1)
        row = RecordTag.objects.get(organization=self.org_a, es_doc_id="legacy-1")
        self.assertEqual(row.tag, "s")
        self.assertEqual(row.system_name, "WS-01")
