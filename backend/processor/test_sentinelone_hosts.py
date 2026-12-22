"""Unit tests for SentinelOne console host helpers (#323)."""

from django.test import TestCase

from .sentinelone_hosts import (
    SENTINELONE_SELECTION_CONSOLE_URL,
    SENTINELONE_SELECTION_CUSTOM,
    is_recognized_sentinelone_host,
    normalize_sentinelone_console_url,
    region_prefix_from_host,
    resolve_sentinelone_console_url,
    selection_from_base_url,
    validate_custom_sentinelone_console_url,
    validate_sentinelone_console_url,
)


class SentinelOneHostNormalizeTests(TestCase):
    def test_paste_full_url_strips_path_query_and_lowercases_host(self):
        self.assertEqual(
            validate_sentinelone_console_url("https://USEA1-Contoso.sentinelone.net/some/path?x=1"),
            "https://usea1-contoso.sentinelone.net",
        )

    def test_bare_hostname_becomes_https_origin(self):
        self.assertEqual(
            validate_sentinelone_console_url("usea1-contoso.sentinelone.net"),
            "https://usea1-contoso.sentinelone.net",
        )

    def test_accepts_sentinelone_com(self):
        self.assertEqual(
            validate_sentinelone_console_url("https://usea1-contoso.sentinelone.com/"),
            "https://usea1-contoso.sentinelone.com",
        )

    def test_rejects_http(self):
        with self.assertRaises(ValueError) as ctx:
            validate_sentinelone_console_url("http://usea1-contoso.sentinelone.net")
        self.assertIn("https", str(ctx.exception).lower())

    def test_rejects_foreign_domain(self):
        with self.assertRaises(ValueError) as ctx:
            validate_sentinelone_console_url("https://evil.example.com")
        self.assertIn("sentinelone", str(ctx.exception).lower())

    def test_rejects_credentials_in_url(self):
        with self.assertRaises(ValueError) as ctx:
            validate_sentinelone_console_url("https://user:pass@usea1-contoso.sentinelone.net")
        self.assertIn("credential", str(ctx.exception).lower())

    def test_rejects_non_default_port(self):
        with self.assertRaises(ValueError) as ctx:
            validate_sentinelone_console_url("https://usea1-contoso.sentinelone.net:8443")
        self.assertIn("port", str(ctx.exception).lower())

    def test_rejects_protocol_relative_url(self):
        with self.assertRaises(ValueError) as ctx:
            validate_sentinelone_console_url("//usea1-contoso.sentinelone.net")
        self.assertIn("https", str(ctx.exception).lower())
        with self.assertRaises(ValueError):
            normalize_sentinelone_console_url("//usea1-contoso.sentinelone.net")

    def test_region_prefix_from_recognized_host(self):
        self.assertEqual(
            region_prefix_from_host("usea1-contoso.sentinelone.net"),
            "usea1",
        )
        self.assertEqual(
            region_prefix_from_host("https://euce1-fabrikam.sentinelone.net"),
            "euce1",
        )
        self.assertIsNone(region_prefix_from_host("evil.example.com"))
        self.assertIsNone(region_prefix_from_host("contoso.sentinelone.net"))

    def test_region_prefix_rejects_protocol_relative_input(self):
        # Must not treat "//usea1-…" as a hostname and return "//usea1".
        self.assertIsNone(region_prefix_from_host("//usea1-contoso.sentinelone.net"))
        self.assertFalse(is_recognized_sentinelone_host("//usea1-contoso.sentinelone.net"))


class SentinelOneCustomHostTests(TestCase):
    def test_custom_requires_admin(self):
        with self.assertRaises(ValueError) as ctx:
            validate_custom_sentinelone_console_url(
                "https://s1.proxy.contoso.example",
                is_admin=False,
            )
        self.assertIn("admin", str(ctx.exception).lower())

    def test_custom_accepts_https_non_vendor_host_for_admin(self):
        self.assertEqual(
            validate_custom_sentinelone_console_url(
                "https://s1.proxy.contoso.example/",
                is_admin=True,
            ),
            "https://s1.proxy.contoso.example",
        )

    def test_custom_rejects_http_and_credentials(self):
        with self.assertRaises(ValueError):
            validate_custom_sentinelone_console_url(
                "http://s1.proxy.contoso.example",
                is_admin=True,
            )
        with self.assertRaises(ValueError):
            validate_custom_sentinelone_console_url(
                "https://user:token@s1.proxy.contoso.example",
                is_admin=True,
            )

    def test_custom_rejects_non_default_port(self):
        with self.assertRaises(ValueError) as ctx:
            validate_custom_sentinelone_console_url(
                "https://s1.proxy.contoso.example:8443",
                is_admin=True,
            )
        self.assertIn("port", str(ctx.exception).lower())

    def test_custom_accepts_recognized_host_when_pasted(self):
        self.assertEqual(
            validate_custom_sentinelone_console_url(
                "https://usea1-contoso.sentinelone.net/settings",
                is_admin=True,
            ),
            "https://usea1-contoso.sentinelone.net",
        )


class SentinelOneSelectionHelperTests(TestCase):
    def test_recognized_host_maps_to_console_url(self):
        self.assertEqual(
            selection_from_base_url("https://usea1-contoso.sentinelone.net"),
            SENTINELONE_SELECTION_CONSOLE_URL,
        )
        self.assertEqual(
            selection_from_base_url("https://usea1-contoso.sentinelone.com/"),
            SENTINELONE_SELECTION_CONSOLE_URL,
        )

    def test_anything_else_maps_to_custom(self):
        self.assertEqual(
            selection_from_base_url("https://s1.proxy.contoso.example"),
            SENTINELONE_SELECTION_CUSTOM,
        )
        self.assertEqual(
            selection_from_base_url("http://usea1-contoso.sentinelone.net"),
            SENTINELONE_SELECTION_CUSTOM,
        )
        self.assertEqual(selection_from_base_url(""), SENTINELONE_SELECTION_CUSTOM)

    def test_resolve_console_url_selection(self):
        selection, origin = resolve_sentinelone_console_url(
            selection=SENTINELONE_SELECTION_CONSOLE_URL,
            console_url="https://usea1-contoso.sentinelone.net/path",
        )
        self.assertEqual(selection, SENTINELONE_SELECTION_CONSOLE_URL)
        self.assertEqual(origin, "https://usea1-contoso.sentinelone.net")

    def test_resolve_custom_requires_admin(self):
        with self.assertRaises(ValueError):
            resolve_sentinelone_console_url(
                selection=SENTINELONE_SELECTION_CUSTOM,
                console_url="https://s1.proxy.contoso.example",
                is_admin=False,
            )
        selection, origin = resolve_sentinelone_console_url(
            selection=SENTINELONE_SELECTION_CUSTOM,
            console_url="https://s1.proxy.contoso.example",
            is_admin=True,
        )
        self.assertEqual(selection, SENTINELONE_SELECTION_CUSTOM)
        self.assertEqual(origin, "https://s1.proxy.contoso.example")

    def test_normalize_helper_rejects_credentials_before_validate(self):
        with self.assertRaises(ValueError):
            normalize_sentinelone_console_url("https://alice:secret@usea1-contoso.sentinelone.net")

    def test_is_recognized_host(self):
        self.assertTrue(is_recognized_sentinelone_host("usea1-contoso.sentinelone.net"))
        self.assertFalse(is_recognized_sentinelone_host("sentinelone.net"))
        self.assertFalse(is_recognized_sentinelone_host("evil.example.com"))
