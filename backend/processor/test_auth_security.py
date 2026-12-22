"""JWT versioning, throttling, and invite tokens (#668)."""

from __future__ import annotations

from django.contrib.auth.models import User
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from rest_framework_simplejwt.tokens import RefreshToken

from processor.models import AuthAuditEvent, UserSecurity
from processor.password_tokens import consume_password_setup_token, create_password_setup_token
from processor.user_security import get_or_create_security, revoke_user_auth


class AuthSecurityTests(TestCase):
    def setUp(self) -> None:
        self.user = User.objects.create_user(username="contractor1", password="old-pass-12345!")
        self.user.email = "c1@example.com"
        self.user.save(update_fields=["email"])
        get_or_create_security(self.user)
        self.client = APIClient()

    def test_disable_bumps_token_version_and_blocks_jwt(self):
        refresh = RefreshToken.for_user(self.user)
        sec = UserSecurity.objects.get(user=self.user)
        refresh["tv"] = sec.token_version
        access = str(refresh.access_token)
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])
        revoke_user_auth(self.user)
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
        resp = self.client.get("/api/organizations/")
        self.assertIn(resp.status_code, (401, 403))

    def test_set_password_token_is_single_use(self):
        raw, _ = create_password_setup_token(user=self.user, created_by=None)
        resp = self.client.post(
            "/api/auth/set-password/",
            {"token": raw, "password": "new-strong-pass-9876!"},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        second = self.client.post(
            "/api/auth/set-password/",
            {"token": raw, "password": "another-strong-pass-9876!"},
            format="json",
        )
        self.assertEqual(second.status_code, 400)
        self.assertIsNone(consume_password_setup_token(raw))

    def test_login_writes_audit_event(self):
        from django.core.cache import cache

        cache.clear()
        AuthAuditEvent.objects.all().delete()
        resp = self.client.post(
            "/api/token/",
            {"username": "contractor1", "password": "old-pass-12345!"},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(AuthAuditEvent.objects.filter(event_type="login_success").exists())

    @override_settings(
        CACHES={
            "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
        }
    )
    def test_login_throttle_after_failures(self):
        for _ in range(9):
            self.client.post(
                "/api/token/",
                {"username": "contractor1", "password": "wrong"},
                format="json",
            )
        blocked = self.client.post(
            "/api/token/",
            {"username": "contractor1", "password": "wrong"},
            format="json",
        )
        self.assertEqual(blocked.status_code, 429)
