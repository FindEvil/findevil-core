"""Tests for EDR connectivity mapping and staleness (#584)."""

from datetime import datetime, timedelta, timezone

from django.test import TestCase

from processor.edr_connectivity import (
    EDR_SYNC_STALE_HOURS,
    is_edr_sync_stale,
    resolve_edr_agent_display,
    vendor_edr_online_state,
)
from processor.models import Organization, System


class EdrConnectivityHelperTests(TestCase):
    def test_vendor_state_prefers_edr_online_state(self):
        meta = {"edr_online_state": "offline", "edr_status": "Online"}
        self.assertEqual(vendor_edr_online_state(meta), "offline")

    def test_stale_when_missing_last_seen(self):
        self.assertTrue(is_edr_sync_stale(None))
        self.assertTrue(is_edr_sync_stale(""))

    def test_fresh_within_window(self):
        now = datetime(2026, 6, 20, 15, 0, tzinfo=timezone.utc)
        last = (now - timedelta(hours=EDR_SYNC_STALE_HOURS - 1)).isoformat().replace("+00:00", "Z")
        self.assertFalse(is_edr_sync_stale(last, now=now))

    def test_stale_after_24h(self):
        now = datetime(2026, 6, 20, 15, 0, tzinfo=timezone.utc)
        last = (now - timedelta(hours=EDR_SYNC_STALE_HOURS + 1)).isoformat().replace("+00:00", "Z")
        self.assertTrue(is_edr_sync_stale(last, now=now))


class EdrConnectivityDisplayTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="Acme", folder_path="Acme")
        self.now = datetime(2026, 6, 20, 15, 0, tzinfo=timezone.utc)
        self.fresh_sync = (self.now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        self.stale_sync = (self.now - timedelta(hours=30)).isoformat().replace("+00:00", "Z")

    def _system(self, **meta) -> System:
        return System.objects.create(
            organization=self.org,
            name="WS-01",
            os="Windows",
            system_info_source="edr_api",
            system_metadata=meta,
        )

    def test_online_fresh_shows_online(self):
        system = self._system(
            edr_platform="CrowdStrike",
            edr_online_state="online",
            last_edr_sync=self.fresh_sync,
        )
        self.assertEqual(resolve_edr_agent_display(system, now=self.now), ("online", "Online"))

    def test_online_stale_never_unqualified_online(self):
        system = self._system(
            edr_platform="CrowdStrike",
            edr_online_state="online",
            last_edr_sync=self.stale_sync,
        )
        status, label = resolve_edr_agent_display(system, now=self.now)
        self.assertEqual(status, "unknown")
        self.assertEqual(label, "Unknown (stale sync)")

    def test_offline_stays_offline_when_stale(self):
        system = self._system(
            edr_platform="CrowdStrike",
            edr_online_state="offline",
            last_edr_sync=self.stale_sync,
        )
        self.assertEqual(resolve_edr_agent_display(system, now=self.now), ("offline", "Offline"))

    def test_decommissioned_sentinelone(self):
        system = self._system(
            edr_platform="SentinelOne",
            edr_online_state="decommissioned",
            last_edr_sync=self.fresh_sync,
        )
        self.assertEqual(
            resolve_edr_agent_display(system, now=self.now), ("unknown", "Decommissioned")
        )
