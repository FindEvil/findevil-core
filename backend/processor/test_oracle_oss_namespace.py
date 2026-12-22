"""OCI namespace validation guards against SSRF via endpoint URL construction."""

from django.test import SimpleTestCase

from processor.storage_backends.oracle_oss import (
    build_oci_s3_endpoint,
    is_valid_oci_namespace,
)


class OracleNamespaceValidationTests(SimpleTestCase):
    def test_valid_namespace(self):
        self.assertTrue(is_valid_oci_namespace("my-namespace_1"))

    def test_rejects_path_injection(self):
        malicious = "169.254.169.254/latest/meta-data"
        self.assertFalse(is_valid_oci_namespace(malicious))
        with self.assertRaises(ValueError):
            build_oci_s3_endpoint(malicious, "us-phoenix-1")

    def test_build_endpoint_uses_namespace_subdomain(self):
        url = build_oci_s3_endpoint("myns", "us-phoenix-1")
        self.assertEqual(
            url,
            "https://myns.compat.objectstorage.us-phoenix-1.oraclecloud.com",
        )
