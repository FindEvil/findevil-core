"""Tests for OrganizationIdentity sync safety (prune + merge)."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, TestCase

from processor.identity_artifacts import (
    _aggregate_evtx_group_privilege_observations,
    _aggregate_from_user_bearing_indices,
    _merge_privilege_observations,
    merge_identity_candidates,
    sync_organization_identities,
)
from processor.models import Organization, OrganizationIdentity


class IdentitySyncSafetyTests(TestCase):
    def setUp(self):
        self.org = Organization.objects.create(name="sync-test-case")
        self.registry_only = OrganizationIdentity.objects.create(
            organization=self.org,
            sid="S-1-5-21-1-2-3-1001",
            display_name="alice",
            artifact_sources=["registry_profilelist"],
            system_names=["WS-01"],
        )

    def _mock_es_pipeline(
        self,
        *,
        user_rows: list[dict] | None = None,
        registry_rows: list[dict] | None = None,
        registry_error: Exception | None = None,
        evtx_rows: list[dict] | None = None,
    ):
        user_rows = user_rows if user_rows is not None else []
        registry_rows = registry_rows if registry_rows is not None else []
        evtx_rows = evtx_rows if evtx_rows is not None else []

        patches = [
            patch(
                "processor.identity_artifacts.get_case_name_for_es",
                return_value="sync-test-case",
            ),
            patch("processor.identity_artifacts.get_es_client", return_value=MagicMock()),
            patch(
                "processor.identity_artifacts._aggregate_from_user_bearing_indices",
                return_value=user_rows,
            ),
            patch(
                "processor.identity_artifacts._aggregate_evtx_group_privilege_observations",
                return_value=evtx_rows,
            ),
        ]
        if registry_error is not None:
            patches.append(
                patch(
                    "processor.identity_artifacts._aggregate_from_registry",
                    side_effect=registry_error,
                )
            )
        else:
            patches.append(
                patch(
                    "processor.identity_artifacts._aggregate_from_registry",
                    return_value=registry_rows,
                )
            )
        return patches

    def test_registry_failure_does_not_prune_existing_identities(self):
        patches = self._mock_es_pipeline(registry_error=Exception("ES timeout"))
        for item in patches:
            item.start()
        try:
            sync_organization_identities(self.org)
        finally:
            for item in patches:
                item.stop()

        self.assertTrue(OrganizationIdentity.objects.filter(id=self.registry_only.id).exists())

    def test_merge_preserves_artifact_sources_on_partial_update(self):
        self.registry_only.first_seen = datetime(2024, 1, 1, tzinfo=timezone.utc)
        self.registry_only.last_seen = datetime(2024, 3, 1, tzinfo=timezone.utc)
        self.registry_only.save(update_fields=["first_seen", "last_seen"])
        evtx_row = {
            "sid": "S-1-5-21-1-2-3-1001",
            "display_name": "alice",
            "username_variants": ["alice"],
            "first_seen": datetime(2024, 1, 2, tzinfo=timezone.utc),
            "last_seen": datetime(2024, 6, 1, tzinfo=timezone.utc),
            "system_names": ["WS-02"],
            "artifact_sources": ["evtx"],
            "profile_paths": [],
            "observed_groups": [],
            "observed_privileges": [],
            "rdp_destinations": [],
        }
        patches = self._mock_es_pipeline(user_rows=[evtx_row])
        for item in patches:
            item.start()
        try:
            sync_organization_identities(self.org)
        finally:
            for item in patches:
                item.stop()

        self.registry_only.refresh_from_db()
        self.assertEqual(
            set(self.registry_only.artifact_sources),
            {"registry_profilelist", "evtx"},
        )
        self.assertEqual(set(self.registry_only.system_names), {"WS-01", "WS-02"})
        self.assertEqual(
            self.registry_only.first_seen,
            datetime(2024, 1, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(
            self.registry_only.last_seen,
            datetime(2024, 6, 1, tzinfo=timezone.utc),
        )

    def test_complete_aggregation_prunes_stale_identities(self):
        stale = OrganizationIdentity.objects.create(
            organization=self.org,
            display_name="stale-user",
            artifact_sources=["evtx"],
        )
        evtx_row = {
            "sid": "S-1-5-21-1-2-3-1001",
            "display_name": "alice",
            "username_variants": ["alice"],
            "first_seen": None,
            "last_seen": None,
            "system_names": ["WS-01"],
            "artifact_sources": ["registry_profilelist"],
            "profile_paths": [],
            "observed_groups": [],
            "observed_privileges": [],
            "rdp_destinations": [],
        }
        patches = self._mock_es_pipeline(user_rows=[], registry_rows=[evtx_row])
        for item in patches:
            item.start()
        try:
            sync_organization_identities(self.org)
        finally:
            for item in patches:
                item.stop()

        self.assertFalse(OrganizationIdentity.objects.filter(id=stale.id).exists())
        self.assertTrue(OrganizationIdentity.objects.filter(id=self.registry_only.id).exists())

    def test_sync_normalizes_display_name_instead_of_deleting(self):
        """Non-canonical display_name rows must survive sync (e.g. CONTOSO\\alice)."""
        legacy = OrganizationIdentity.objects.create(
            organization=self.org,
            sid="S-1-5-21-1-2-3-1002",
            display_name="CONTOSO\\alice",
            artifact_sources=["registry_profilelist"],
            system_names=["WS-01"],
        )
        evtx_row = {
            "sid": "S-1-5-21-1-2-3-1002",
            "display_name": "contoso\\alice",
            "username_variants": ["contoso\\alice", "CONTOSO\\alice"],
            "first_seen": datetime(2024, 2, 1, tzinfo=timezone.utc),
            "last_seen": datetime(2024, 5, 1, tzinfo=timezone.utc),
            "system_names": ["WS-01"],
            "artifact_sources": ["evtx"],
            "profile_paths": [],
            "observed_groups": [],
            "observed_privileges": [],
            "rdp_destinations": [],
        }
        patches = self._mock_es_pipeline(user_rows=[evtx_row])
        for item in patches:
            item.start()
        try:
            sync_organization_identities(self.org)
        finally:
            for item in patches:
                item.stop()

        self.assertTrue(OrganizationIdentity.objects.filter(id=legacy.id).exists())
        legacy.refresh_from_db()
        self.assertEqual(legacy.display_name, "contoso\\alice")
        self.assertEqual(
            set(legacy.artifact_sources),
            {"registry_profilelist", "evtx"},
        )

    def test_sync_heals_poisoned_epoch_first_seen_and_sets_domain(self):
        """Existing epoch-0 first_seen is replaced and stale group aliases stripped on sync."""
        poisoned = OrganizationIdentity.objects.create(
            organization=self.org,
            sid=None,
            display_name="rpatel",
            username_variants=["rpatel", "administrators"],
            first_seen=datetime(1970, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
            last_seen=datetime(2026, 9, 14, 21, 39, 17, tzinfo=timezone.utc),
            artifact_sources=["powershell", "evtx-v2"],
            system_names=["LELCO1D-RAPATE1"],
        )
        evtx_row = {
            "sid": "S-1-5-21-304286589-1440248189-965413785-2745",
            "display_name": "llcp\\rpatel",
            "username_variants": ["llcp\\rpatel", "rpatel"],
            "first_seen": datetime(2026, 7, 10, 15, 1, 1, tzinfo=timezone.utc),
            "last_seen": datetime(2026, 9, 14, 21, 39, 17, tzinfo=timezone.utc),
            "system_names": ["LELCO1D-RAPATE1"],
            "artifact_sources": ["evtx-v2", "powershell"],
            "profile_paths": [],
            "observed_groups": [],
            "observed_privileges": [],
            "rdp_destinations": [],
        }
        patches = self._mock_es_pipeline(user_rows=[evtx_row])
        for item in patches:
            item.start()
        try:
            sync_organization_identities(self.org)
        finally:
            for item in patches:
                item.stop()

        poisoned.refresh_from_db()
        self.assertEqual(poisoned.sid, "S-1-5-21-304286589-1440248189-965413785-2745")
        self.assertEqual(poisoned.display_name, "llcp\\rpatel")
        self.assertEqual(poisoned.account_type, "domain")
        self.assertEqual(poisoned.first_seen, datetime(2026, 7, 10, 15, 1, 1, tzinfo=timezone.utc))
        self.assertIn("rpatel", poisoned.username_variants)
        self.assertNotIn("administrators", poisoned.username_variants)


class IdentityPrivilegePerfTests(SimpleTestCase):
    def test_merge_privilege_observations_collapses_across_logon_ids(self):
        existing = [
            {
                "name": "SeDebugPrivilege",
                "first_seen": "2024-06-01T10:00:00+00:00",
                "last_seen": "2024-06-01T12:00:00+00:00",
                "logon_id": "0x200",
                "source": "4672",
            }
        ]
        incoming = [
            # Earlier event should update first_seen without replacing latest logon_id.
            {
                "name": "sedebugprivilege",
                "first_seen": "2024-06-01T08:00:00+00:00",
                "last_seen": "2024-06-01T08:00:00+00:00",
                "logon_id": "0x100",
                "source": "4672",
            },
            # Later event should advance last_seen and logon_id.
            {
                "name": "SeDebugPrivilege",
                "first_seen": "2024-06-01T15:00:00+00:00",
                "last_seen": "2024-06-01T15:00:00+00:00",
                "logon_id": "0x300",
                "source": "4672",
            },
            # Distinct privilege remains separate.
            {
                "name": "SeImpersonatePrivilege",
                "first_seen": "2024-06-01T09:00:00+00:00",
                "last_seen": "2024-06-01T09:00:00+00:00",
                "logon_id": "0x150",
                "source": "4672",
            },
        ]

        merged = _merge_privilege_observations(existing, incoming)
        self.assertEqual(len(merged), 2)
        by_name = {obs["name"]: obs for obs in merged}
        dbg = by_name["SeDebugPrivilege"]
        self.assertEqual(dbg["first_seen"], "2024-06-01T08:00:00+00:00")
        self.assertEqual(dbg["last_seen"], "2024-06-01T15:00:00+00:00")
        self.assertEqual(dbg["logon_id"], "0x300")

    def test_aggregate_evtx_group_privilege_preaggregates_pages(self):
        pages = [
            {
                "hits": {
                    "hits": [
                        {
                            "_source": {
                                "actor": {
                                    "user": {
                                        "uid": "S-1-5-18",
                                        "name": "SYSTEM",
                                    }
                                },
                                "system_name": "WS-01",
                                "@timestamp": "2024-06-01T01:00:00+00:00",
                                "unmapped": {
                                    "privilege_names": ["SeDebugPrivilege"],
                                    "logon_id": "0x10",
                                },
                            },
                            "sort": [1, 1],
                        }
                        for _ in range(200)
                    ]
                }
            },
            {
                "hits": {
                    "hits": [
                        {
                            "_source": {
                                "actor": {
                                    "user": {
                                        "uid": "S-1-5-18",
                                        "name": "NT AUTHORITY\\SYSTEM",
                                    }
                                },
                                "system_name": "WS-02",
                                "@timestamp": "2024-06-01T02:00:00+00:00",
                                "unmapped": {
                                    "group_names": ["Administrators"],
                                    "group_sids": ["S-1-5-32-544"],
                                    "privilege_names": ["SeDebugPrivilege", "SeBackupPrivilege"],
                                    "logon_id": "0x20",
                                },
                            },
                            "sort": [2, 1],
                        }
                    ]
                }
            },
        ]
        es = MagicMock()
        es.open_point_in_time.return_value = {"id": "pit-1"}
        es.search.side_effect = pages

        rows = _aggregate_evtx_group_privilege_observations(es, "contoso")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["sid"], "S-1-5-18")
        self.assertEqual(row["display_name"], "nt authority\\SYSTEM")
        self.assertEqual(set(row["system_names"]), {"WS-01", "WS-02"})
        self.assertEqual(len(row["observed_groups"]), 1)
        self.assertEqual(len(row["observed_privileges"]), 2)
        privs = {p["name"]: p for p in row["observed_privileges"]}
        self.assertEqual(privs["SeDebugPrivilege"]["first_seen"], "2024-06-01T01:00:00Z")
        self.assertEqual(privs["SeDebugPrivilege"]["last_seen"], "2024-06-01T02:00:00Z")
        self.assertEqual(privs["SeDebugPrivilege"]["logon_id"], "0x20")
        es.close_point_in_time.assert_called_once()

    def test_merge_identity_candidates_scales_linearly_on_4672_burst(self):
        priv_names = [f"SePriv{i}" for i in range(10)]
        raw_rows = [
            {
                "sid": "S-1-5-18",
                "display_name": "nt authority\\SYSTEM",
                "username_variants": ["SYSTEM"],
                "first_seen": None,
                "last_seen": None,
                "system_names": ["WS-01"],
                "artifact_sources": ["evtx"],
                "profile_paths": [],
                "observed_groups": [],
                "observed_privileges": [
                    {
                        "name": pname,
                        "first_seen": f"2024-06-01T00:00:{idx % 60:02d}+{idx:05d}",
                        "last_seen": f"2024-06-01T{idx // 3600:02d}:{(idx // 60) % 60:02d}:{idx % 60:02d}+00:00",
                        "logon_id": f"0x{idx:x}",
                        "source": "4672",
                    }
                    for pname in priv_names
                ],
                "rdp_destinations": [],
            }
            for idx in range(5000)
        ]

        t0 = time.monotonic()
        merged = merge_identity_candidates(raw_rows)
        elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 5.0)
        self.assertEqual(len(merged), 1)
        privs = merged[0]["observed_privileges"]
        self.assertEqual(len(privs), 10)
        for p in privs:
            self.assertEqual(p["logon_id"], f"0x{4999:x}")

    def test_evtx_sid_domain_and_valid_min_ts_rollup(self):
        """EVTX actor.user.uid + domain populate SID, domain\\user, and non-epoch first_seen."""
        es = MagicMock()
        es.search.side_effect = [
            {
                "aggregations": {
                    "sid": {
                        "buckets": [
                            {
                                "key": {"sid": "S-1-5-21-304286589-1440248189-965413785-2745"},
                                "names": {
                                    "buckets": [
                                        {"key": "rpatel"},
                                        {"key": "administrators"},
                                        {"key": "otheruser"},
                                    ]
                                },
                                "domains": {"buckets": [{"key": "llcp"}]},
                                "valid_min_ts": {
                                    "min_ts": {"value_as_string": "2026-07-10T15:01:01.976Z"}
                                },
                                "max_ts": {"value_as_string": "2026-07-26T11:16:24.413Z"},
                                "systems": {"buckets": [{"key": "LELCO1D-RAPATE1"}]},
                                "sources": {"buckets": [{"key": "evtx-v2"}]},
                            }
                        ]
                    }
                }
            },
            {
                "aggregations": {
                    "name": {
                        "buckets": [
                            {
                                "key": {"name": "rpatel"},
                                "sids": {
                                    "buckets": [
                                        {"key": "S-1-5-21-304286589-1440248189-965413785-2745"}
                                    ]
                                },
                                "domains": {"buckets": [{"key": "llcp"}]},
                                "valid_min_ts": {
                                    "min_ts": {"value_as_string": "2026-07-10T15:01:01.976Z"}
                                },
                                "max_ts": {"value_as_string": "2026-09-14T21:39:17.865Z"},
                                "systems": {"buckets": [{"key": "LELCO1D-RAPATE1"}]},
                                "sources": {"buckets": [{"key": "powershell"}]},
                            }
                        ]
                    }
                }
            },
        ]
        rows = _aggregate_from_user_bearing_indices(es, "Beta_IR")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["sid"], "S-1-5-21-304286589-1440248189-965413785-2745")
        self.assertEqual(row["display_name"], "llcp\\rpatel")
        self.assertIn("rpatel", row["username_variants"])
        self.assertNotIn("administrators", row["username_variants"])
        self.assertNotIn("otheruser", row["username_variants"])
        self.assertEqual(
            row["first_seen"], datetime(2026, 7, 10, 15, 1, 1, 976000, tzinfo=timezone.utc)
        )
