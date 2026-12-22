"""Platform storage uses the instance role when key env vars are empty (#665 AC-7)."""

from __future__ import annotations

from django.test import SimpleTestCase, override_settings

from processor.storage_backends.platform import (
    get_platform_storage_config,
    platform_storage_configured,
)


class PlatformStorageIamTests(SimpleTestCase):
    @override_settings(
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="evidence-bucket",
        PLATFORM_STORAGE_REGION="us-west-2",
        PLATFORM_STORAGE_ACCESS_KEY_ID="",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="",
    )
    def test_configured_without_static_keys(self) -> None:
        self.assertTrue(platform_storage_configured())

    @override_settings(
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="evidence-bucket",
        PLATFORM_STORAGE_REGION="us-west-2",
        PLATFORM_STORAGE_ACCESS_KEY_ID="",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="",
    )
    def test_credentials_omitted_for_instance_role(self) -> None:
        provider, config, credentials = get_platform_storage_config()
        self.assertEqual(provider, "aws_s3")
        self.assertEqual(config["bucket"], "evidence-bucket")
        self.assertEqual(credentials, {})

    @override_settings(
        PLATFORM_STORAGE_PROVIDER="aws_s3",
        PLATFORM_STORAGE_BUCKET="evidence-bucket",
        PLATFORM_STORAGE_REGION="us-west-2",
        PLATFORM_STORAGE_ACCESS_KEY_ID="AKIATEST",
        PLATFORM_STORAGE_SECRET_ACCESS_KEY="secret",
    )
    def test_explicit_keys_still_supported(self) -> None:
        _, _, credentials = get_platform_storage_config()
        self.assertEqual(credentials["access_key_id"], "AKIATEST")
