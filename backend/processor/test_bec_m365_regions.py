from django.test import SimpleTestCase

from processor.bec_connectors.m365.regions import (
    M365_CLOUD_COMMERCIAL,
    M365_CLOUD_GCC_HIGH,
    admin_consent_url,
    graph_base_url,
    management_api_base_url,
)


class M365RegionTests(SimpleTestCase):
    def test_commercial_graph_host(self):
        self.assertEqual(graph_base_url(M365_CLOUD_COMMERCIAL), "https://graph.microsoft.com")

    def test_gcc_high_graph_host(self):
        self.assertEqual(graph_base_url(M365_CLOUD_GCC_HIGH), "https://graph.microsoft.us")

    def test_admin_consent_url_contains_client_id(self):
        url = admin_consent_url(
            cloud=M365_CLOUD_COMMERCIAL,
            tenant="organizations",
            client_id="app-client-id",
            redirect_uri="https://app.example/callback",
            state="abc",
        )
        self.assertIn("app-client-id", url)
        self.assertIn("adminconsent", url)

    def test_management_api_commercial(self):
        self.assertTrue(
            management_api_base_url(M365_CLOUD_COMMERCIAL).startswith("https://manage.")
        )
