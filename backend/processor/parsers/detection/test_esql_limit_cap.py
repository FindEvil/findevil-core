"""Compiled ES|QL always carries a LIMIT no larger than the caller's cap."""

from django.test import SimpleTestCase

from processor.parsers.detection.sigma_esql import inject_esql_tenant_scope


class EsqlLimitCapTests(SimpleTestCase):
    def test_missing_limit_is_added(self):
        query = inject_esql_tenant_scope(
            "from evtx | where metadata.event_code == \"4104\"",
            case_name="contoso",
            system_name="WS-01",
            size=500,
        )
        self.assertIn("| limit 500", query)

    def test_larger_limit_is_lowered(self):
        query = inject_esql_tenant_scope(
            "from evtx | where metadata.event_code == \"4104\" | limit 5000",
            case_name="contoso",
            size=500,
        )
        self.assertIn("| limit 500", query)
        self.assertNotIn("5000", query)
