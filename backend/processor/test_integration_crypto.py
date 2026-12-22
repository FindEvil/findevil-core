"""Tests for dedicated INTEGRATION_CREDENTIALS_KEY hardening (issue #480 / Spec H)."""

from __future__ import annotations

import base64
import hashlib
import json
import warnings
from io import StringIO
from unittest import mock

from cryptography.fernet import Fernet
from django.contrib.auth.models import User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from processor.integration_crypto import (
    MISSING_KEY_MESSAGE,
    REENCRYPT_NEEDED_MESSAGE,
    MissingIntegrationCredentialsKey,
    ReencryptNeeded,
    decrypt_secret,
    encrypt_secret,
    encrypted_secret_status,
    fallback_fernet,
)
from processor.models import (
    Organization,
    OrganizationFalconIntegration,
    OrganizationStorageBackend,
    OrganizationVirusTotalIntegration,
    UserProfile,
)


def _fernet_key() -> str:
    return Fernet.generate_key().decode()


def _encrypt_with_fallback(plain: str, secret_key: str) -> str:
    digest = hashlib.sha256(secret_key.encode("utf-8")).digest()
    key = base64.urlsafe_b64encode(digest)
    return Fernet(key).encrypt(plain.encode("utf-8")).decode("ascii")


class IntegrationCryptoKeyGateTests(TestCase):
    """AC 29–31: production refuses SECRET_KEY fallback; DEBUG keeps it."""

    def test_debug_on_encrypts_with_secret_key_fallback_when_dedicated_unset(self):
        with override_settings(
            DEBUG=True, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY="test-secret-key"
        ):
            token = encrypt_secret("FAKE-S1-TOKEN-0000")
            self.assertEqual(decrypt_secret(token), "FAKE-S1-TOKEN-0000")
            # Ciphertext must be openable with the fallback Fernet alone.
            self.assertEqual(
                fallback_fernet().decrypt(token.encode("ascii")).decode("utf-8"),
                "FAKE-S1-TOKEN-0000",
            )

    def test_debug_off_encrypt_raises_naming_missing_setting(self):
        with override_settings(
            DEBUG=False, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY="prod-secret-key"
        ):
            with self.assertRaises(MissingIntegrationCredentialsKey) as ctx:
                encrypt_secret("FAKE-S1-TOKEN-0000")
            self.assertIn("INTEGRATION_CREDENTIALS_KEY", str(ctx.exception))
            self.assertEqual(str(ctx.exception), MISSING_KEY_MESSAGE)

    def test_debug_off_decrypt_raises_when_dedicated_unset(self):
        # Seal under fallback while DEBUG is on, then refuse decrypt in production.
        with override_settings(
            DEBUG=True, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY="prod-secret-key"
        ):
            token = encrypt_secret("stored-under-fallback")
        with override_settings(
            DEBUG=False, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY="prod-secret-key"
        ):
            with self.assertRaises(MissingIntegrationCredentialsKey):
                decrypt_secret(token)

    def test_debug_off_with_dedicated_key_round_trips(self):
        key = _fernet_key()
        with override_settings(
            DEBUG=False, INTEGRATION_CREDENTIALS_KEY=key, SECRET_KEY="prod-secret-key"
        ):
            token = encrypt_secret("FAKE-S1-TOKEN-0000")
            self.assertEqual(decrypt_secret(token), "FAKE-S1-TOKEN-0000")
            # Must not be openable with the SECRET_KEY fallback.
            with self.assertRaises(Exception):
                fallback_fernet().decrypt(token.encode("ascii"))

    def test_legacy_falcon_key_counts_with_deprecation_warning(self):
        """Only FALCON_CREDENTIALS_KEY is set (settings + preferred env empty)."""
        key = _fernet_key()
        with mock.patch.dict(
            "os.environ",
            {"FALCON_CREDENTIALS_KEY": key, "INTEGRATION_CREDENTIALS_KEY": ""},
            clear=False,
        ):
            with override_settings(
                DEBUG=False,
                INTEGRATION_CREDENTIALS_KEY="",
                SECRET_KEY="prod-secret-key",
            ):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    token = encrypt_secret("legacy-ok")
                    self.assertEqual(decrypt_secret(token), "legacy-ok")
                self.assertTrue(
                    any(
                        issubclass(w.category, DeprecationWarning)
                        and "FALCON_CREDENTIALS_KEY" in str(w.message)
                        for w in caught
                    )
                )


class IntegrationCryptoReencryptStatusTests(TestCase):
    """AC 32: show re-encrypt needed instead of failing silently."""

    def test_decrypt_raises_reencrypt_needed_for_fallback_ciphertext(self):
        secret_key = "migrate-me-secret"
        token = _encrypt_with_fallback("old-secret", secret_key)
        key = _fernet_key()
        with override_settings(DEBUG=False, INTEGRATION_CREDENTIALS_KEY=key, SECRET_KEY=secret_key):
            with self.assertRaises(ReencryptNeeded) as ctx:
                decrypt_secret(token)
            self.assertEqual(str(ctx.exception), REENCRYPT_NEEDED_MESSAGE)
            self.assertEqual(encrypted_secret_status(token), REENCRYPT_NEEDED_MESSAGE)

    def test_decrypt_with_dedicated_key_does_not_call_fallback_fernet(self):
        """AC 29/32: production runtime never probes SECRET_KEY fallback."""
        secret_key = "migrate-me-secret"
        token = _encrypt_with_fallback("old-secret", secret_key)
        other_token = Fernet(Fernet.generate_key()).encrypt(b"orphan").decode("ascii")
        key = _fernet_key()
        with override_settings(DEBUG=False, INTEGRATION_CREDENTIALS_KEY=key, SECRET_KEY=secret_key):
            with mock.patch("processor.integration_crypto.fallback_fernet") as mocked:
                with self.assertRaises(ReencryptNeeded):
                    decrypt_secret(token)
                mocked.assert_not_called()
                with self.assertRaises(ReencryptNeeded):
                    decrypt_secret(other_token)
                mocked.assert_not_called()
            self.assertEqual(encrypted_secret_status(other_token), REENCRYPT_NEEDED_MESSAGE)

    def test_encrypted_secret_status_surfaces_decrypt_value_error(self):
        """Wrong-key ciphertext with no dedicated key still yields a last_error string."""
        other_token = Fernet(Fernet.generate_key()).encrypt(b"orphan").decode("ascii")
        with override_settings(
            DEBUG=True, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY="dev-secret-key"
        ):
            self.assertEqual(
                encrypted_secret_status(other_token),
                "Could not decrypt stored secret",
            )

    def test_falcon_get_surfaces_reencrypt_message(self):
        org = Organization.objects.create(name="Contoso", folder_path="Contoso")
        user = User.objects.create_user(username="alice", password="pass12345")
        profile, _ = UserProfile.get_or_create_for_user(user)
        profile.organization = org
        profile.save(update_fields=["organization"])
        secret_key = "django-test-secret"
        token = _encrypt_with_fallback("falcon-secret", secret_key)
        OrganizationFalconIntegration.objects.create(
            organization=org,
            api_region="us-1",
            api_base_url="https://api.crowdstrike.com",
            client_id="abcd1234wxyz5678",
            client_secret_encrypted=token,
        )
        key = _fernet_key()
        client = APIClient()
        client.force_authenticate(user=user)
        with override_settings(DEBUG=True, INTEGRATION_CREDENTIALS_KEY=key, SECRET_KEY=secret_key):
            res = client.get(f"/api/organizations/{org.id}/integrations/crowdstrike/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json().get("last_error"), REENCRYPT_NEEDED_MESSAGE)


class ReencryptIntegrationSecretsCommandTests(TestCase):
    """AC 32: management command dry-run, idempotent, counts only."""

    def setUp(self):
        self.secret_key = "cmd-secret-key"
        self.dedicated = _fernet_key()
        self.org = Organization.objects.create(name="Contoso", folder_path="Contoso")

    def _create_fallback_rows(self):
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_region="us-1",
            api_base_url="https://api.crowdstrike.com",
            client_id="abcd1234wxyz5678",
            client_secret_encrypted=_encrypt_with_fallback("falcon-plain", self.secret_key),
        )
        OrganizationVirusTotalIntegration.objects.create(
            organization=self.org,
            api_key_encrypted=_encrypt_with_fallback("vt-plain", self.secret_key),
        )
        OrganizationStorageBackend.objects.create(
            organization=self.org,
            provider="aws_s3",
            config={"bucket": "contoso-bucket", "region": "us-east-1"},
            credentials_encrypted=_encrypt_with_fallback(
                json.dumps({"access_key_id": "AKIAEXAMPLE", "secret_access_key": "secret"}),
                self.secret_key,
            ),
        )

    def test_requires_dedicated_key(self):
        with override_settings(
            DEBUG=True, INTEGRATION_CREDENTIALS_KEY="", SECRET_KEY=self.secret_key
        ):
            with self.assertRaises(CommandError) as ctx:
                call_command("reencrypt_integration_secrets")
            self.assertIn("INTEGRATION_CREDENTIALS_KEY", str(ctx.exception))

    def test_dry_run_does_not_write(self):
        self._create_fallback_rows()
        falcon_before = OrganizationFalconIntegration.objects.get(
            organization=self.org
        ).client_secret_encrypted
        out = StringIO()
        with override_settings(
            DEBUG=True,
            INTEGRATION_CREDENTIALS_KEY=self.dedicated,
            SECRET_KEY=self.secret_key,
        ):
            call_command("reencrypt_integration_secrets", "--dry-run", stdout=out)
        falcon_after = OrganizationFalconIntegration.objects.get(
            organization=self.org
        ).client_secret_encrypted
        self.assertEqual(falcon_before, falcon_after)
        text = out.getvalue()
        self.assertIn("mode=dry-run", text)
        self.assertIn("migrated=1", text)
        self.assertNotIn("falcon-plain", text)
        self.assertNotIn("Contoso", text)

    def test_migrate_then_idempotent(self):
        self._create_fallback_rows()
        out1 = StringIO()
        with override_settings(
            DEBUG=True,
            INTEGRATION_CREDENTIALS_KEY=self.dedicated,
            SECRET_KEY=self.secret_key,
        ):
            call_command("reencrypt_integration_secrets", stdout=out1)
            self.assertEqual(
                decrypt_secret(
                    OrganizationFalconIntegration.objects.get(
                        organization=self.org
                    ).client_secret_encrypted
                ),
                "falcon-plain",
            )
            self.assertEqual(
                decrypt_secret(
                    OrganizationVirusTotalIntegration.objects.get(
                        organization=self.org
                    ).api_key_encrypted
                ),
                "vt-plain",
            )
            creds = json.loads(
                decrypt_secret(
                    OrganizationStorageBackend.objects.get(
                        organization=self.org
                    ).credentials_encrypted
                )
            )
            self.assertEqual(creds["access_key_id"], "AKIAEXAMPLE")

            out2 = StringIO()
            call_command("reencrypt_integration_secrets", stdout=out2)

        self.assertIn("migrated=1", out1.getvalue())  # per kind lines
        self.assertIn("already_migrated=1", out2.getvalue())
        # Second run must not report fresh migrations for the three kinds.
        self.assertRegex(out2.getvalue(), r"total:.*migrated=0")

    def test_undecryptable_rows_left_and_counted(self):
        other_key_token = Fernet(Fernet.generate_key()).encrypt(b"orphan").decode("ascii")
        OrganizationFalconIntegration.objects.create(
            organization=self.org,
            api_region="us-1",
            api_base_url="https://api.crowdstrike.com",
            client_id="abcd1234wxyz5678",
            client_secret_encrypted=other_key_token,
        )
        out = StringIO()
        with override_settings(
            DEBUG=True,
            INTEGRATION_CREDENTIALS_KEY=self.dedicated,
            SECRET_KEY=self.secret_key,
        ):
            call_command("reencrypt_integration_secrets", stdout=out)
        row = OrganizationFalconIntegration.objects.get(organization=self.org)
        self.assertEqual(row.client_secret_encrypted, other_key_token)
        self.assertIn("failed=1", out.getvalue())


class ProductionSaveRejectsMissingKeyTests(TestCase):
    """Saving through encrypt_secret fails in production without the dedicated key."""

    def test_encrypt_secret_message_is_admin_facing(self):
        with override_settings(DEBUG=False, INTEGRATION_CREDENTIALS_KEY=""):
            with self.assertRaises(MissingIntegrationCredentialsKey) as ctx:
                encrypt_secret("never-stored")
            msg = str(ctx.exception)
            self.assertIn("INTEGRATION_CREDENTIALS_KEY", msg)
            self.assertNotIn("SECRET_KEY", msg)
