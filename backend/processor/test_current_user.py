"""Tests for /api/me and UserProfile creation."""

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import UserProfile


class CurrentUserApiTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="meuser", password="pass")
        self.client = APIClient()
        self.client.force_authenticate(user=self.user)

    def test_get_me_creates_profile_with_auth_provider(self):
        res = self.client.get("/api/me")
        self.assertEqual(res.status_code, 200)
        profile = UserProfile.objects.get(user=self.user)
        self.assertEqual(profile.auth_provider, UserProfile.AUTH_PROVIDER_LOCAL)
