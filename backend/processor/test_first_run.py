"""First-run setup is public only while zero users exist, then closed forever."""

from __future__ import annotations

from django.contrib.auth.models import User
from django.test import TestCase
from rest_framework.test import APIClient

from processor.models import FirstRunGate, Organization, UserProfile

PASSWORD = "S3cure-Setup-Phrase"
PAYLOAD = {
    "username": "admin",
    "password": PASSWORD,
    "organization_name": "Contoso Lab",
}


class FirstRunApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_get_available_when_no_users(self):
        res = self.client.get("/api/first-run/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data, {"available": True})

    def test_post_creates_superuser_and_organization(self):
        res = self.client.post("/api/first-run/", PAYLOAD, format="json")
        self.assertEqual(res.status_code, 201)
        self.assertEqual(set(res.data.keys()), {"username", "organization"})
        self.assertNotIn("password", res.data)
        self.assertEqual(res.data["username"], "admin")
        user = User.objects.get(username="admin")
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.is_staff)
        self.assertTrue(user.check_password(PASSWORD))
        org = Organization.objects.get(pk=res.data["organization"]["id"])
        self.assertEqual(org.name, "Contoso Lab")
        self.assertTrue(org.folder_path)
        profile = UserProfile.objects.get(user=user)
        self.assertEqual(profile.organization_id, org.id)
        self.assertTrue(FirstRunGate.objects.get(pk=1).consumed)

    def test_second_post_is_closed(self):
        first = self.client.post("/api/first-run/", PAYLOAD, format="json")
        self.assertEqual(first.status_code, 201)
        second = self.client.post(
            "/api/first-run/",
            {
                "username": "other",
                "password": PASSWORD,
                "organization_name": "Other Org",
            },
            format="json",
        )
        self.assertEqual(second.status_code, 404)
        self.assertEqual(second.data, {"available": False})
        self.assertEqual(User.objects.count(), 1)
        self.assertEqual(self.client.get("/api/first-run/").status_code, 404)

    def test_stays_closed_after_every_user_is_deleted(self):
        self.client.post("/api/first-run/", PAYLOAD, format="json")
        User.objects.all().delete()
        self.assertFalse(User.objects.exists())
        res = self.client.post("/api/first-run/", PAYLOAD, format="json")
        self.assertEqual(res.status_code, 404)
        self.assertEqual(User.objects.count(), 0)
        self.assertTrue(FirstRunGate.objects.get(pk=1).consumed)

    def test_existing_user_closes_the_gate(self):
        User.objects.create_user(username="already", password=PASSWORD)
        self.assertFalse(FirstRunGate.objects.get(pk=1).consumed)
        res = self.client.post("/api/first-run/", PAYLOAD, format="json")
        self.assertEqual(res.status_code, 404)
        self.assertTrue(FirstRunGate.objects.get(pk=1).consumed)
        self.assertFalse(User.objects.filter(username="admin").exists())

    def test_invalid_password_does_not_consume_the_gate(self):
        res = self.client.post(
            "/api/first-run/",
            {**PAYLOAD, "password": "short"},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("password", res.data)
        self.assertFalse(User.objects.exists())
        self.assertFalse(FirstRunGate.objects.get(pk=1).consumed)
        self.assertEqual(self.client.get("/api/first-run/").status_code, 200)

    def test_blank_organization_is_rejected(self):
        res = self.client.post(
            "/api/first-run/",
            {**PAYLOAD, "organization_name": "   "},
            format="json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(User.objects.exists())

    def test_lost_claim_does_not_create_a_user(self):
        """The second conditional update loses. Setup stays closed with no account."""
        claimed = FirstRunGate.objects.filter(pk=1, consumed=False).update(consumed=True)
        self.assertEqual(claimed, 1)
        lost = FirstRunGate.objects.filter(pk=1, consumed=False).update(consumed=True)
        self.assertEqual(lost, 0)
        res = self.client.post("/api/first-run/", PAYLOAD, format="json")
        self.assertEqual(res.status_code, 404)
        self.assertEqual(User.objects.count(), 0)
        self.assertTrue(FirstRunGate.objects.get(pk=1).consumed)


class FirstRunAuthTests(TestCase):
    def test_no_credentials_required(self):
        res = APIClient().get("/api/first-run")
        self.assertEqual(res.status_code, 200)
