"""Unit tests for LogonId-defined reconstructed Identity sessions (REQ-ID-023)."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from processor.identity_artifacts import (
    _project_session_event,
    build_session_search_path,
    query_identity_sessions,
    query_session_events,
    query_session_events_with_meta,
    session_completeness,
)


def _hit(
    *,
    system: str,
    logon_id: str,
    event_code: str,
    ts: str,
    sid: str = "S-1-5-21-111-222-333-1001",
    name: str = "admin",
) -> dict:
    return {
        "_source": {
            "case_name": "Acme",
            "system_name": system,
            "@timestamp": ts,
            "actor": {
                "user": {"uid": sid, "name": name},
                "session": {"uid": logon_id},
            },
            "unmapped": {"logon_id": logon_id, "event_id": int(event_code)},
            "metadata": {"event_code": event_code},
        }
    }


class SessionCompletenessTest(unittest.TestCase):
    def test_inferred_without_lifecycle(self) -> None:
        self.assertEqual(session_completeness({"4798", "5379", "1102"}), "inferred")

    def test_complete_with_logon_logoff(self) -> None:
        self.assertEqual(session_completeness({"4624", "4634", "4672"}), "complete")

    def test_open_ended_start_only(self) -> None:
        self.assertEqual(session_completeness({"4624", "4672"}), "open_ended")


class BuildSessionSearchPathTest(unittest.TestCase):
    def test_contains_system_df_and_logon_q(self) -> None:
        path = build_session_search_path(6, system_name="WS-01", logon_id="0xabc")
        self.assertTrue(path.startswith("/organization/6/search?"))
        self.assertIn("index=evtx", path)
        self.assertIn("q=0xabc", path)
        self.assertIn("df=", path)
        self.assertIn("system_name", path)
        self.assertNotIn("unmapped.logon_id", path)


class QueryIdentitySessionsReconstructionTest(unittest.TestCase):
    def test_wipe_remnant_inferred_session_with_clear_signal(self) -> None:
        """4798 + 1102 + 5379 on same LogonId, no 4624/4634 → one inferred session."""
        lid = "0x5e37600"
        host = "WS-01"
        hits = [
            _hit(system=host, logon_id=lid, event_code="4798", ts="2024-06-01T12:00:00Z"),
            _hit(system=host, logon_id=lid, event_code="1102", ts="2024-06-01T12:01:00Z"),
            _hit(system=host, logon_id=lid, event_code="5379", ts="2024-06-01T12:02:00Z"),
            _hit(system=host, logon_id=lid, event_code="5379", ts="2024-06-01T12:03:00Z"),
            _hit(system=host, logon_id=lid, event_code="4798", ts="2024-06-01T12:04:00Z"),
        ]
        es = MagicMock()
        # discovery → expand (same LogonId fan-out) → host wipe windows
        es.search.side_effect = [
            {"hits": {"hits": hits}},
            {"hits": {"hits": hits}},
            {"hits": {"hits": []}},
        ]
        results = query_identity_sessions(
            es,
            "Acme",
            sid="S-1-5-21-111-222-333-1001",
            org_id=6,
        )
        self.assertEqual(len(results), 1)
        s = results[0]
        self.assertEqual(s["logon_id"], lid)
        self.assertEqual(s["system_name"], host)
        self.assertEqual(s["completeness"], "inferred")
        self.assertEqual(s["event_count"], 5)
        self.assertIn("security_log_cleared", s["signals"])
        self.assertTrue(set(s["sample_event_codes"]) >= {"4798", "1102", "5379"})
        self.assertIn("/organization/6/search?", s["search_path"] or "")
        self.assertIn("q=", s["search_path"] or "")

    def test_fanout_from_1102_only_via_root_subject_logon_id(self) -> None:
        """1102 has unmapped.logon_id; 4798/5379 only have root SubjectLogonId."""
        lid = "0x5e37600"
        host = "WS-01"
        clear_hit = {
            "_source": {
                "case_name": "Acme",
                "system_name": host,
                "@timestamp": "2024-06-01T12:01:00Z",
                "actor": {
                    "user": {"uid": "S-1-5-21-111-222-333-1001", "name": "admin"},
                    "session": {"uid": lid},
                },
                "unmapped": {"logon_id": lid, "event_id": 1102},
                "metadata": {"event_code": "1102"},
            }
        }

        def remnant(code: str, ts: str) -> dict:
            return {
                "_source": {
                    "case_name": "Acme",
                    "system_name": host,
                    "@timestamp": ts,
                    "SubjectLogonId": lid,
                    "search_blob": f"SubjectLogonId={lid} EventID={code}",
                    "metadata": {"event_code": code},
                    "unmapped": {"event_id": int(code)},
                }
            }

        expand_hits = [
            remnant("4798", "2024-06-01T12:00:00Z"),
            clear_hit,
            remnant("5379", "2024-06-01T12:02:00Z"),
            remnant("5379", "2024-06-01T12:03:00Z"),
            remnant("4798", "2024-06-01T12:04:00Z"),
        ]
        es = MagicMock()
        es.search.side_effect = [
            {"hits": {"hits": [clear_hit]}},
            {"hits": {"hits": expand_hits}},
            {"hits": {"hits": []}},
        ]
        results = query_identity_sessions(
            es,
            "Acme",
            sid="S-1-5-21-111-222-333-1001",
            org_id=6,
        )
        self.assertEqual(len(results), 1)
        s = results[0]
        self.assertEqual(s["event_count"], 5)
        self.assertTrue(set(s["sample_event_codes"]) >= {"4798", "1102", "5379"})

    def test_same_logon_id_two_hosts_are_separate(self) -> None:
        lid = "0xabc"
        hits = [
            _hit(system="WS-01", logon_id=lid, event_code="4798", ts="2024-06-01T12:00:00Z"),
            _hit(system="WS-02", logon_id=lid, event_code="5379", ts="2024-06-01T12:01:00Z"),
        ]
        es = MagicMock()
        es.search.side_effect = [
            {"hits": {"hits": hits}},
            {"hits": {"hits": [hits[0]]}},
            {"hits": {"hits": [hits[1]]}},
            {"hits": {"hits": []}},
        ]
        results = query_identity_sessions(es, "Acme", sid="S-1-5-21-111-222-333-1001", org_id=1)
        self.assertEqual(len(results), 2)
        hosts = {r["system_name"] for r in results}
        self.assertEqual(hosts, {"WS-01", "WS-02"})

    def test_complete_lifecycle_when_present(self) -> None:
        lid = "0x1a2b3c"
        hits = [
            _hit(system="HOST-A", logon_id=lid, event_code="4624", ts="2024-06-01T10:00:00Z"),
            _hit(system="HOST-A", logon_id=lid, event_code="4672", ts="2024-06-01T10:01:00Z"),
            _hit(system="HOST-A", logon_id=lid, event_code="4634", ts="2024-06-01T11:00:00Z"),
        ]
        es = MagicMock()
        es.search.side_effect = [
            {"hits": {"hits": hits}},
            {"hits": {"hits": hits}},
            {"hits": {"hits": []}},
        ]
        results = query_identity_sessions(es, "Acme", sid="S-1-5-21-111-222-333-1001", org_id=1)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["completeness"], "complete")
        self.assertNotIn("security_log_cleared", results[0]["signals"])


class ProjectSessionEventTest(unittest.TestCase):
    def test_preserves_5379_credman_fields_for_timeline(self) -> None:
        src = {
            "type": "evtx",
            "system_name": "WS-01",
            "@timestamp": "2024-06-01T12:00:00Z",
            "metadata": {"event_code": "5379", "log_name": "Security"},
            "message": "CONTOSO\\alice successfully read 1 from Credential Manager",
            "process": {"pid": 4242},
            "resources": [
                {
                    "name": "WindowsLive:target=virtualapp/didlogical",
                    "type": "Credential Manager target",
                }
            ],
            "unmapped": {
                "event_id": 5379,
                "count_of_credentials_returned": 1,
                "return_code": 0,
                "credential_read_succeeded": True,
                "credential_target": "WindowsLive:target=virtualapp/didlogical",
                "evtx_system": {"keywords": "0x8020000000000000"},
                "evtx_event_data": {
                    "TargetName": "WindowsLive:target=virtualapp/didlogical",
                    "CountOfCredentialsReturned": 1,
                    "ReturnCode": 0,
                },
            },
        }
        out = _project_session_event(src)
        um = out["unmapped"]
        self.assertEqual(um["count_of_credentials_returned"], 1)
        self.assertEqual(um["return_code"], 0)
        self.assertTrue(um["credential_read_succeeded"])
        self.assertEqual(um["credential_target"], "WindowsLive:target=virtualapp/didlogical")
        self.assertEqual(um["evtx_system"]["keywords"], "0x8020000000000000")
        self.assertEqual(out["resources"][0]["name"], "WindowsLive:target=virtualapp/didlogical")
        self.assertIn("successfully read", out["message"])
        # Do not ship full unused trees
        self.assertNotIn("evtx_raw", out)

    def test_preserves_4798_target_and_caller_process(self) -> None:
        src = {
            "type": "evtx",
            "system_name": "WS-01",
            "metadata": {"event_code": "4798"},
            "user": {"name": "bob", "uid": "S-1-5-21-111-222-333-1002"},
            "process": {
                "name": "SharpHound.exe",
                "file": {"path": "C:\\Tools\\SharpHound.exe"},
            },
            "unmapped": {
                "event_id": 4798,
                "evtx_event_data": {
                    "TargetUserName": "bob",
                    "CallerProcessName": "C:\\Tools\\SharpHound.exe",
                },
            },
        }
        out = _project_session_event(src)
        self.assertEqual(out["user"]["name"], "bob")
        self.assertEqual(out["process"]["name"], "SharpHound.exe")
        self.assertEqual(
            out["unmapped"]["evtx_event_data"]["CallerProcessName"],
            "C:\\Tools\\SharpHound.exe",
        )

    def test_preserves_scheduled_task_name(self) -> None:
        src = {
            "type": "evtx",
            "system_name": "WS-01",
            "metadata": {"event_code": "4699"},
            "actor": {"user": {"name": "alice"}},
            "unmapped": {
                "event_id": 4699,
                "channel": "Security",
                "evtx_event_data": {
                    "SubjectUserName": "alice",
                    "TaskName": r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
                },
            },
        }
        out = _project_session_event(src)
        self.assertEqual(
            out["unmapped"]["evtx_event_data"]["TaskName"],
            r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
        )
        self.assertEqual(out["unmapped"]["evtx_event_data"]["SubjectUserName"], "alice")


class QuerySessionEventsTest(unittest.TestCase):
    def test_returns_chronological_slim_hits(self) -> None:
        lid = "0x5e37600"
        host = "WS-01"
        hits = [
            _hit(system=host, logon_id=lid, event_code="4798", ts="2024-06-01T12:04:00Z"),
            _hit(system=host, logon_id=lid, event_code="1102", ts="2024-06-01T12:01:00Z"),
            _hit(system=host, logon_id=lid, event_code="5379", ts="2024-06-01T12:02:00Z"),
        ]
        # ES returns already sorted asc when we request sort; mock as returned order
        ordered = [
            hits[1],
            hits[2],
            hits[0],
        ]
        es = MagicMock()
        es.search.return_value = {"hits": {"hits": ordered}}
        results = query_session_events(es, "Acme", system_name=host, logon_id=lid, size=100)
        self.assertEqual(len(results), 3)
        codes = [str((r.get("metadata") or {}).get("event_code") or "") for r in results]
        self.assertEqual(codes, ["1102", "5379", "4798"])
        self.assertEqual(results[0].get("type"), "evtx")
        self.assertEqual(results[0].get("system_name"), host)
        self.assertIn("unmapped", results[0])
        # fan-out query used search_blob clause
        body = es.search.call_args.kwargs.get("body") or es.search.call_args[1].get("body")
        should = body["query"]["bool"]["must"][2]["bool"]["should"]
        self.assertTrue(any("search_blob" in str(c) for c in should))

    def test_empty_when_missing_params(self) -> None:
        es = MagicMock()
        self.assertEqual(
            query_session_events(es, "Acme", system_name="", logon_id="0x1"),
            [],
        )
        es.search.assert_not_called()

    def test_with_meta_returns_true_total_and_bounds(self) -> None:
        lid = "0x1ea69a"
        host = "WS-01"
        es = MagicMock()
        es.search.return_value = {
            "hits": {
                "total": {"value": 1200, "relation": "eq"},
                "hits": [
                    _hit(system=host, logon_id=lid, event_code="5379", ts="2026-07-10T08:01:00Z"),
                ],
            },
            "aggregations": {
                "min_ts": {"value_as_string": "2026-07-10T08:01:00Z"},
                "max_ts": {"value_as_string": "2026-07-26T11:16:00Z"},
            },
        }
        meta = query_session_events_with_meta(es, "Acme", system_name=host, logon_id=lid, size=500)
        self.assertEqual(meta["total"], 1200)
        self.assertEqual(meta["earliest"], "2026-07-10T08:01:00Z")
        self.assertEqual(meta["latest"], "2026-07-26T11:16:00Z")
        self.assertEqual(len(meta["results"]), 1)

    def test_identity_sessions_uses_agg_bounds_and_total(self) -> None:
        lid = "0x1ea69a"
        host = "WS-01"
        discovery = [_hit(system=host, logon_id=lid, event_code="5379", ts="2026-07-26T11:16:00Z")]
        es = MagicMock()
        es.search.side_effect = [
            {"hits": {"hits": discovery}},
            {
                "hits": {"total": {"value": 1200, "relation": "eq"}, "hits": discovery},
                "aggregations": {
                    "min_ts": {"value_as_string": "2026-07-10T08:01:00Z"},
                    "max_ts": {"value_as_string": "2026-07-26T11:16:00Z"},
                },
            },
            {"hits": {"hits": []}},
        ]
        results = query_identity_sessions(es, "Acme", sid="S-1-5-21-1-2-3-1001", org_id=6)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["event_count"], 1200)
        self.assertEqual(results[0]["first_seen"], "2026-07-10T08:01:00Z")
        self.assertEqual(results[0]["last_seen"], "2026-07-26T11:16:00Z")


if __name__ == "__main__":
    unittest.main()
