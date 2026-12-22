"""BEC gap / connection status helpers."""

from datetime import datetime, timezone

from django.test import SimpleTestCase, override_settings

from processor.bec_connectors.gaps import SourceCheckStatus, overall_connection_status
from processor.bec_connectors.m365.collection import (
    M365_MESSAGE_TRACE_INCREMENTAL_DAYS,
    M365_MESSAGE_TRACE_INITIAL_DAYS,
    _message_trace_window_start,
    _purview_audit_poll_kwargs,
)
from processor.models import BEC_CONNECTION_STATUS_CHOICES


class BecGapsTests(SimpleTestCase):
    def test_overall_status_only_valid_choices(self):
        valid = {c[0] for c in BEC_CONNECTION_STATUS_CHOICES}
        cases = [
            {},
            {"sources": {"a": {"status": SourceCheckStatus.OK.value}}},
            {"sources": {"a": {"status": SourceCheckStatus.OK.value}, "b": {"status": "error"}}},
            {"sources": {"a": {"status": SourceCheckStatus.NOT_PROPAGATED.value}}},
        ]
        for source_gaps in cases:
            status = overall_connection_status(source_gaps)
            self.assertIn(status, valid, msg=f"got {status} for {source_gaps}")

    @override_settings(
        M365_BEC_PURVIEW_AUDIT_POLL_INTERVAL_SEC=4,
        M365_BEC_PURVIEW_AUDIT_MAX_WAIT_SEC=120,
    )
    def test_purview_poll_kwargs_respect_settings(self):
        kw = _purview_audit_poll_kwargs()
        self.assertEqual(kw["poll_interval_sec"], 4)
        self.assertEqual(kw["max_polls"], 30)

    def test_message_trace_initial_window_is_90_days(self):
        end = datetime(2026, 6, 1, tzinfo=timezone.utc)
        start = _message_trace_window_start(end, last_collection_at=None)
        self.assertEqual((end - start).days, M365_MESSAGE_TRACE_INITIAL_DAYS)

    def test_message_trace_incremental_window_is_10_days(self):
        end = datetime(2026, 6, 1, tzinfo=timezone.utc)
        last = datetime(2026, 5, 20, tzinfo=timezone.utc)
        start = _message_trace_window_start(end, last_collection_at=last)
        self.assertEqual((end - start).days, M365_MESSAGE_TRACE_INCREMENTAL_DAYS)
