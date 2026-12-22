"""Unit tests for hostname history normalization, merging, and EVTX provenance."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import MagicMock

from django.test import SimpleTestCase, TestCase

from processor.hostname_history import (
    extract_evtx_6011_from_es,
    extract_evtx_observed_hostnames_from_es,
    merge_evtx_6011_into_hostname_history,
    merge_hostname_history_entries,
    normalize_utc_iso,
)
from processor.models import Organization, System


class NormalizeUtcIsoTests(SimpleTestCase):
    def test_handles_supported_formats(self):
        self.assertEqual(
            normalize_utc_iso(datetime(2025, 2, 14, 18, 3, 5, tzinfo=timezone.utc)),
            "2025-02-14T18:03:05Z",
        )
        self.assertEqual(
            normalize_utc_iso(datetime(2025, 2, 14, 18, 3, 5)),
            "2025-02-14T18:03:05Z",
        )
        self.assertEqual(
            normalize_utc_iso("2025-02-14T13:03:05-05:00"),
            "2025-02-14T18:03:05Z",
        )
        self.assertEqual(
            normalize_utc_iso("2025-02-14T18:03:05Z"),
            "2025-02-14T18:03:05Z",
        )
        # Unix epoch seconds (2025-02-14T18:03:05Z)
        self.assertEqual(normalize_utc_iso(1739556185), "2025-02-14T18:03:05Z")
        # Unix epoch milliseconds
        self.assertEqual(normalize_utc_iso(1739556185000), "2025-02-14T18:03:05Z")
        # Windows FILETIME 100ns ticks for 2025-02-14T18:03:05Z
        filetime = (1739556185 + 11644473600) * 10_000_000
        self.assertEqual(normalize_utc_iso(filetime), "2025-02-14T18:03:05Z")
        self.assertEqual(normalize_utc_iso(str(filetime)), "2025-02-14T18:03:05Z")

    def test_rejects_sentinels_and_invalid_values(self):
        self.assertEqual(normalize_utc_iso("1700-01-01T00:00:00"), "Unknown")
        self.assertEqual(normalize_utc_iso(0), "Unknown")
        self.assertEqual(normalize_utc_iso("Unknown"), "Unknown")
        self.assertEqual(normalize_utc_iso("not-a-date"), "Unknown")
        self.assertEqual(normalize_utc_iso(None), "Unknown")
        self.assertEqual(normalize_utc_iso(True), "Unknown")


class MergeHostnameHistoryTests(SimpleTestCase):
    def test_merges_without_clobbering_and_expands_observed_window(self):
        existing = [
            {
                "hostname": "WS-01",
                "date": "2025-06-01T10:00:00Z",
                "source": "evtx_6011_new",
                "event_type": "renamed_to",
            },
            {
                "hostname": "WS-01",
                "date": "2025-06-05T00:00:00Z",
                "last_seen": "2025-06-10T00:00:00Z",
                "source": "evtx_observed",
                "event_type": "observed",
            },
        ]
        incoming = [
            {
                "hostname": "WS-01",
                "date": "2025-06-02T00:00:00Z",
                "last_seen": "2025-06-20T00:00:00Z",
                "source": "evtx_observed",
                "event_type": "observed",
            },
            {
                "hostname": "WS-01\x00",
                "date": "2025-06-01T10:00:02Z",
                "source": "registry_computer_name",
                "event_type": "set",
            },
            {
                "hostname": "unknown",
                "date": "2025-06-01T00:00:00Z",
                "source": "evtx_observed",
            },
        ]
        merged = merge_hostname_history_entries(existing, incoming)
        self.assertEqual(len(merged), 3)
        observed = next(e for e in merged if e["source"] == "evtx_observed")
        self.assertEqual(observed["date"], "2025-06-02T00:00:00Z")
        self.assertEqual(observed["last_seen"], "2025-06-20T00:00:00Z")
        # Valid dates sort newest first
        self.assertEqual(merged[0]["source"], "evtx_observed")
        self.assertEqual(merged[1]["source"], "registry_computer_name")
        self.assertEqual(merged[2]["source"], "evtx_6011_new")

    def test_prefers_known_date_over_unknown(self):
        existing = [
            {"hostname": "SRV-APP-01", "date": "Unknown", "source": "registry_computer_name"}
        ]
        incoming = [
            {
                "hostname": "srv-app-01",
                "date": "2024-09-10T12:00:00Z",
                "source": "registry_computer_name",
                "event_type": "set",
            }
        ]
        merged = merge_hostname_history_entries(existing, incoming)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["date"], "2024-09-10T12:00:00Z")
        self.assertEqual(merged[0]["event_type"], "set")

    def test_keeps_distinct_evtx_6011_entries_for_same_hostname(self):
        existing = [
            {
                "hostname": "HOST-A",
                "date": "2025-01-01T00:00:00Z",
                "source": "evtx_6011",
                "event_type": "renamed_from",
            }
        ]
        incoming = [
            {
                "hostname": "HOST-A",
                "date": "2025-06-01T00:00:00Z",
                "source": "evtx_6011",
                "event_type": "renamed_from",
            }
        ]
        merged = merge_hostname_history_entries(existing, incoming)
        self.assertEqual(len(merged), 2)
        dates = sorted(e["date"] for e in merged)
        self.assertEqual(dates, ["2025-01-01T00:00:00Z", "2025-06-01T00:00:00Z"])


class Evtx6011AndObservedEsTests(TestCase):
    def test_merge_evtx_6011_records_old_and_new_names_and_preserves_registry(self):
        org = Organization.objects.create(name="Contoso", folder_path="Contoso")
        system = System.objects.create(
            organization=org,
            name="WS-01",
            hostname="WS-01",
            hostname_history=[
                {
                    "hostname": "WS-01",
                    "date": "2024-01-01T00:00:00Z",
                    "source": "registry_install_date",
                    "event_type": "installed",
                }
            ],
        )
        event = {
            "time_ms": 1739556185000,
            "old_name": "WS-OLD",
            "new_name": "WS-01",
        }
        merge_evtx_6011_into_hostname_history(system, [event])
        # Repeat merge to confirm idempotency
        merge_evtx_6011_into_hostname_history(system, [event])
        system.refresh_from_db()
        sources = {(e["hostname"], e["source"]): e for e in system.hostname_history}
        self.assertEqual(len(sources), 3)
        self.assertEqual(sources[("WS-OLD", "evtx_6011")]["date"], "2025-02-14T18:03:05Z")
        self.assertEqual(sources[("WS-OLD", "evtx_6011")]["event_type"], "renamed_from")
        self.assertEqual(sources[("WS-01", "evtx_6011_new")]["date"], "2025-02-14T18:03:05Z")
        self.assertEqual(sources[("WS-01", "evtx_6011_new")]["event_type"], "renamed_to")
        self.assertIn(("WS-01", "registry_install_date"), sources)

    def test_extract_evtx_observed_hostnames_parses_buckets_and_handles_errors(self):
        es = MagicMock()
        es.search.return_value = {
            "aggregations": {
                "by_hostname": {
                    "buckets": [
                        {
                            "key": "WS-01",
                            "first_seen": {"value_as_string": "2025-01-02T00:00:00.000Z"},
                            "last_seen": {"value_as_string": "2025-03-04T12:00:00.000Z"},
                        },
                        {
                            "key": "unknown",
                            "first_seen": {"value_as_string": "2025-01-01T00:00:00.000Z"},
                            "last_seen": {"value_as_string": "2025-01-01T00:00:00.000Z"},
                        },
                    ]
                }
            }
        }
        entries = extract_evtx_observed_hostnames_from_es(es, "Contoso", "WS-01")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["hostname"], "WS-01")
        self.assertEqual(entries[0]["date"], "2025-01-02T00:00:00Z")
        self.assertEqual(entries[0]["last_seen"], "2025-03-04T12:00:00Z")
        self.assertEqual(entries[0]["source"], "evtx_observed")

        es.search.side_effect = RuntimeError("ES down")
        self.assertEqual(extract_evtx_observed_hostnames_from_es(es, "Contoso", "WS-01"), [])

    def test_extract_evtx_6011_from_es_ignores_non_6011_hits(self):
        es = MagicMock()
        es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_source": {
                            "@timestamp": "2025-02-14T18:03:05Z",
                            "metadata": {"event_code": "4624"},
                            "unmapped": {"evtx_event_data": {"Data": ["A", "B"]}},
                        }
                    },
                    {
                        "_source": {
                            "@timestamp": "2025-02-14T18:03:05Z",
                            "metadata": {"event_code": "6011"},
                            "unmapped": {"evtx_event_data": {"Data": ["WIN-OLD", "DC-01"]}},
                        }
                    },
                ]
            }
        }
        entries = extract_evtx_6011_from_es(es, "Contoso", "DC-01")
        self.assertEqual(len(entries), 2)
        by_source = {e["source"]: e for e in entries}
        self.assertEqual(by_source["evtx_6011"]["hostname"], "WIN-OLD")
        self.assertEqual(by_source["evtx_6011_new"]["hostname"], "DC-01")

    def test_extract_evtx_6011_from_es_parses_ocsf_unmapped_data_raw(self):
        from processor.parsers.evtx.evtx_ocsf import evtx_to_ocsf

        raw_event = {
            "Event": {
                "System": {
                    "Channel": "System",
                    "EventID": 6011,
                    "Computer": "DC-01",
                    "TimeCreated_attributes": {
                        "SystemTime": "2025-02-14T18:03:05.000000000Z",
                    },
                },
                "EventData": {"Data": ["WIN-OLD", "DC-01"]},
            }
        }
        ocsf_doc = evtx_to_ocsf(raw_event)
        evtx_event_data = (ocsf_doc.get("unmapped") or {}).get("evtx_event_data") or {}
        self.assertIn("_data_raw", evtx_event_data)
        self.assertEqual(evtx_event_data["_data_raw"][:2], ["WIN-OLD", "DC-01"])

        es = MagicMock()
        es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_source": {
                            "@timestamp": "2025-02-14T18:03:05Z",
                            "metadata": {"event_code": "6011"},
                            "unmapped": {"evtx_event_data": evtx_event_data},
                        }
                    }
                ]
            }
        }
        entries = extract_evtx_6011_from_es(es, "Contoso", "DC-01")
        self.assertEqual(len(entries), 2)
        by_source = {e["source"]: e for e in entries}
        self.assertEqual(by_source["evtx_6011"]["hostname"], "WIN-OLD")
        self.assertEqual(by_source["evtx_6011_new"]["hostname"], "DC-01")

    def test_extract_evtx_observed_falls_back_to_device_name_field(self):
        es = MagicMock()

        def _search(*, body, **_kwargs):
            field = body["aggs"]["by_hostname"]["terms"]["field"]
            if field == "device.hostname.keyword":
                return {"aggregations": {"by_hostname": {"buckets": []}}}
            if field == "device.name.keyword":
                return {
                    "aggregations": {
                        "by_hostname": {
                            "buckets": [
                                {
                                    "key": "WS-02",
                                    "first_seen": {"value_as_string": "2025-02-01T00:00:00Z"},
                                    "last_seen": {"value_as_string": "2025-02-02T00:00:00Z"},
                                }
                            ]
                        }
                    }
                }
            return {"aggregations": {"by_hostname": {"buckets": []}}}

        es.search.side_effect = _search
        entries = extract_evtx_observed_hostnames_from_es(es, "Contoso", "SYS-01")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["hostname"], "WS-02")
