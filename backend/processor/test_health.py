"""Tests for GET /api/health."""

import os
from unittest.mock import patch

from django.test import TestCase
from rest_framework.test import APIClient


class HealthApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_health_ok_unauthenticated(self):
        with (
            patch("processor.views_health._ping_database", return_value=True),
            patch("processor.views_health._ping_redis", return_value=True),
        ):
            res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["status"], "ok")
        self.assertEqual(res.data["database"], "ok")
        self.assertEqual(res.data["redis"], "ok")
        self.assertEqual(set(res.data.keys()), {"status", "database", "redis", "demo_mode"})
        self.assertFalse(res.data["demo_mode"])

    def test_demo_mode_follows_fe_small_at_request_time(self):
        with (
            patch("processor.views_health._ping_database", return_value=True),
            patch("processor.views_health._ping_redis", return_value=True),
            patch.dict(os.environ, {"FE_SMALL": "1"}),
        ):
            res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.data["demo_mode"])

    def test_health_trailing_slash(self):
        with (
            patch("processor.views_health._ping_database", return_value=True),
            patch("processor.views_health._ping_redis", return_value=True),
        ):
            res = self.client.get("/api/health/")
        self.assertEqual(res.status_code, 200)

    def test_health_redis_down_returns_503(self):
        with (
            patch("processor.views_health._ping_database", return_value=True),
            patch("processor.views_health._ping_redis", return_value=False),
        ):
            res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.data["status"], "unhealthy")
        self.assertEqual(res.data["redis"], "error")

    def test_health_database_down_returns_503(self):
        with (
            patch("processor.views_health._ping_database", return_value=False),
            patch("processor.views_health._ping_redis", return_value=True),
        ):
            res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.data["database"], "error")
