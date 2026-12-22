"""Unit tests for Sentry privacy scrubbing and opt-in init."""

from __future__ import annotations

import os
from unittest.mock import patch

from django.contrib.auth.models import User
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient, APIRequestFactory, force_authenticate

from processor.fe_env import legacy_codename
from processor.sentry_privacy import before_send, scrub_mapping
from processor.views_sentry import sentry_test_error


class SentryPrivacyScrubberTests(SimpleTestCase):
    def test_scrub_mapping_removes_sensitive_fields(self):
        payload = {
            "authorization": "Bearer super-secret",
            "cookie": "sessionid=abc",
            "query_string": "q=contoso\\\\alice",
            "es_query": {"query": {"match_all": {}}},
            "prompt": "Summarize this triage package…",
            "llm_response": "Here is the analysis…",
            "evidence_path": "/media/org/6/hosts/WS-01/mft.bin",
            "file_path": "C:\\\\Users\\\\alice\\\\AppData\\\\Roaming\\\\evil.exe",
            "safe": "Overview page crashed",
            "nested": {
                "api_key": "abc123",
                "ok": True,
            },
        }
        scrubbed = scrub_mapping(payload)
        self.assertEqual(scrubbed["authorization"], "[Filtered]")
        self.assertEqual(scrubbed["cookie"], "[Filtered]")
        self.assertEqual(scrubbed["query_string"], "[Filtered]")
        self.assertEqual(scrubbed["es_query"], "[Filtered]")
        self.assertEqual(scrubbed["prompt"], "[Filtered]")
        self.assertEqual(scrubbed["llm_response"], "[Filtered]")
        self.assertEqual(scrubbed["evidence_path"], "[Filtered]")
        self.assertEqual(scrubbed["file_path"], "[Filtered]")
        self.assertEqual(scrubbed["safe"], "Overview page crashed")
        self.assertEqual(scrubbed["nested"]["api_key"], "[Filtered]")
        self.assertTrue(scrubbed["nested"]["ok"])

    def test_before_send_strips_request_body_and_user(self):
        event = {
            "request": {
                "method": "POST",
                "url": "https://demo.example.com/api/search/dsl?q=secret",
                "data": {"query": {"match": {"search_blob": "malware"}}},
                "cookies": {"sessionid": "x"},
                "headers": {"Authorization": "Bearer x"},
                "query_string": "q=secret",
            },
            "user": {"id": "42", "email": "alice@contoso.example", "username": "alice"},
            "extra": {"evidence_path": "/tmp/fe-ingest/case.zip", "note": "ok"},
            "exception": {
                "values": [
                    {
                        "type": "TypeError",
                        "value": "Cannot read /media/org/1/evidence.bin",
                        "stacktrace": {
                            "frames": [
                                {
                                    "filename": "views.py",
                                    "vars": {"body": {"hits": ["evidence"]}},
                                }
                            ]
                        },
                    }
                ]
            },
        }
        result = before_send(event, hint={})
        assert result is not None
        self.assertEqual(result["request"]["data"], "[Filtered]")
        self.assertEqual(result["request"]["cookies"], "[Filtered]")
        self.assertEqual(result["request"]["headers"], "[Filtered]")
        self.assertEqual(result["request"]["query_string"], "[Filtered]")
        self.assertTrue(str(result["request"]["url"]).endswith("?[Filtered]"))
        self.assertEqual(result["user"], {"id": "[Filtered]"})
        self.assertEqual(result["extra"]["evidence_path"], "[Filtered]")
        self.assertEqual(result["extra"]["note"], "ok")
        exc = result["exception"]["values"][0]
        self.assertEqual(exc["value"], "[Filtered]")
        self.assertEqual(exc["stacktrace"]["frames"][0]["vars"], "[Filtered]")

    def test_before_send_scrubs_legacy_and_new_scratch_paths(self):
        for path in (
            "/tmp/fe-ingest/case.zip",
            f"/tmp/{legacy_codename()}-ingest/case.zip",
        ):
            event = {
                "extra": {"evidence_path": path, "note": "ok"},
                "exception": {"values": [{"type": "Error", "value": f"read {path}"}]},
            }
            result = before_send(event, hint={})
            assert result is not None
            self.assertEqual(result["extra"]["evidence_path"], "[Filtered]")
            self.assertEqual(result["exception"]["values"][0]["value"], "[Filtered]")


class SentryInitOptInTests(SimpleTestCase):
    def test_init_skipped_without_dsn(self):
        with patch.dict(os.environ, {"SENTRY_DSN": ""}, clear=False):
            os.environ.pop("SENTRY_DSN", None)
            with patch("sentry_sdk.init") as mock_init:
                from file_processor.sentry_init import init_sentry

                self.assertFalse(init_sentry())
                mock_init.assert_not_called()

    def test_init_called_when_dsn_set(self):
        env = {
            "SENTRY_DSN": "https://key@sentry.example/1",
            "SENTRY_ENVIRONMENT": "test",
            "SENTRY_RELEASE": "abc123",
            "SENTRY_TRACES_SAMPLE_RATE": "0",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch("sentry_sdk.init") as mock_init:
                # Force a fresh import path through the function body.
                from file_processor.sentry_init import init_sentry

                self.assertTrue(init_sentry())
                mock_init.assert_called_once()
                kwargs = mock_init.call_args.kwargs
                self.assertEqual(kwargs["dsn"], env["SENTRY_DSN"])
                self.assertEqual(kwargs["environment"], "test")
                self.assertEqual(kwargs["release"], "abc123")
                self.assertEqual(kwargs["traces_sample_rate"], 0.0)
                self.assertFalse(kwargs["data_collection"]["user_info"])
                self.assertEqual(kwargs["data_collection"]["http_bodies"], [])
                self.assertFalse(kwargs["data_collection"]["gen_ai"]["inputs"])
                self.assertIsNotNone(kwargs["before_send"])


class SentryTestErrorEndpointTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.user = User.objects.create_user(username="analyst", password="pass")
        self.staff = User.objects.create_user(username="staffuser", password="pass", is_staff=True)

    def test_anonymous_rejected(self):
        res = self.client.post("/api/ops/sentry-test-error")
        self.assertIn(res.status_code, (401, 403))

    def test_non_staff_forbidden(self):
        self.client.force_authenticate(user=self.user)
        res = self.client.post("/api/ops/sentry-test-error")
        self.assertEqual(res.status_code, 403)

    def test_staff_raises_deliberate_error(self):
        factory = APIRequestFactory()
        request = factory.post("/api/ops/sentry-test-error")
        force_authenticate(request, user=self.staff)
        with self.assertRaisesMessage(RuntimeError, "Deliberate Sentry test error"):
            sentry_test_error(request)
