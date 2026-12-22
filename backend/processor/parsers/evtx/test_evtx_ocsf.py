"""
Tests for EVTX → OCSF (4624). Loads evtx_ocsf without importing processor.parsers package __init__.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path

_PROC = Path(__file__).resolve().parents[2]


def _load_evtx_ocsf():
    sys.modules.setdefault("processor", types.ModuleType("processor"))
    sys.modules.setdefault("processor.parsers", types.ModuleType("processor.parsers"))
    sys.modules.setdefault("processor.parsers.evtx", types.ModuleType("processor.parsers.evtx"))

    spec_ua = importlib.util.spec_from_file_location(
        "processor.user_artifacts", _PROC / "user_artifacts.py"
    )
    mod_ua = importlib.util.module_from_spec(spec_ua)
    sys.modules["processor.user_artifacts"] = mod_ua
    assert spec_ua.loader
    spec_ua.loader.exec_module(mod_ua)

    spec = importlib.util.spec_from_file_location(
        "processor.parsers.evtx.evtx_ocsf", Path(__file__).resolve().parent / "evtx_ocsf.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["processor.parsers.evtx.evtx_ocsf"] = mod
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


_evtx = _load_evtx_ocsf()
_DOSSIER = Path(__file__).resolve().parent / "event_dossiers" / "4624"


class EvtxOcsf4624Test(unittest.TestCase):
    """Security channel 4624: auth vs RDP branch, preservation, golden sample."""

    def test_network_logon_keyed_eventdata_matches_golden(self) -> None:
        raw_path = _DOSSIER / "sample_4624_raw.json"
        ocsf_path = _DOSSIER / "sample_4624_ocsf.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        expected = json.loads(ocsf_path.read_text(encoding="utf-8"))
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc, expected)

    def test_rdp_logon_type_10_uses_class_4005(self) -> None:
        raw = json.loads((_DOSSIER / "sample_4624_raw.json").read_text(encoding="utf-8"))
        raw["Event"]["EventData"]["LogonType"] = 10
        raw["Event"]["EventData"]["IpAddress"] = "10.0.0.5"
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_RDP_CONNECT)
        self.assertEqual(doc["category_uid"], _evtx.OCSF_CATEGORY_UID_NETWORK)
        self.assertEqual(doc["unmapped"]["is_rdp"], True)
        self.assertEqual(doc["unmapped"]["logon_type"], 10)
        self.assertEqual(doc["src_endpoint"]["ip"], "10.0.0.5")

    def test_data_list_index_order_uses_names_4624(self) -> None:
        """EventData.Data[] maps by NAMES_4624_DATA_ORDER (Microsoft order)."""
        ev = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "X",
                    "EventID": 4624,
                    "TimeCreated_attributes": {"SystemTime": "2024-01-01T12:00:00Z"},
                },
                "EventData": {
                    "Data": [
                        "S-1-0-0",
                        "-",
                        "-",
                        "0x0",
                        "S-1-5-21-1",
                        "u",
                        "DOM",
                        "0x1",
                        "3",
                        "Kerberos",
                        "Negotiate",
                        "WS",
                    ]
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        ed = doc["unmapped"]["evtx_event_data"]
        self.assertEqual(ed.get("TargetUserName"), "u")
        self.assertEqual(ed.get("TargetDomainName"), "DOM")
        self.assertEqual(ed.get("LogonType"), "3")
        self.assertEqual(ed.get("LogonProcessName"), "Kerberos")

    def test_get_event_data_index_names_matches_tuple(self) -> None:
        names = _evtx.get_event_data_index_names()
        self.assertEqual(names, list(_evtx.NAMES_4624_DATA_ORDER))

    def test_sigma_security_mapping_not_applied_to_application_channel(self) -> None:
        """Sigma Security EventData merge is Security-only; Application still gets baseline."""
        ev = {
            "Event": {
                "System": {
                    "Channel": "Application",
                    "Computer": "HOST",
                    "EventID": 1000,
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                },
                "EventData": {"TargetUserName": "alice", "LogonType": "3"},
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        # Baseline promotes Target* → user; Sigma-only paths (e.g. AccessMask) stay absent.
        self.assertEqual(doc["user"]["name"], "alice")
        self.assertEqual(doc["logon_type_id"], 3)
        self.assertNotIn("AccessMask", doc)

    def test_universal_baseline_promotes_identity_process_and_device(self) -> None:
        """Unknown EVTX still gets Host-profile actor/session/device/process/endpoints."""
        ev = {
            "Event": {
                "System": {
                    "Channel": "Application",
                    "Computer": "WS-01.contoso.com",
                    "EventID": 9999,
                    "EventRecordID": 55,
                    "Level": 2,
                    "Execution": {"#attributes": {"ProcessID": 4242}},
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                },
                "EventData": {
                    "SubjectUserName": "bob",
                    "SubjectDomainName": "CONTOSO",
                    "SubjectUserSid": "S-1-5-21-111-222-333-1001",
                    "SubjectLogonId": "0xabc",
                    "TargetUserName": "alice",
                    "TargetDomainName": "CONTOSO",
                    "IpAddress": "10.0.0.5",
                    "DestAddress": "10.0.0.9",
                    "DestPort": "443",
                    "ProcessName": "C:\\Windows\\System32\\notepad.exe",
                    "CommandLine": "notepad.exe file.txt",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_EVENT_LOG_ACTIVITY)
        self.assertEqual(doc["actor"]["user"]["name"], "bob")
        self.assertEqual(doc["actor"]["user"]["domain"], "CONTOSO")
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["actor"]["session"]["uid"], "0xabc")
        self.assertEqual(doc["user"]["name"], "alice")
        self.assertEqual(doc["device"]["hostname"], "WS-01")
        self.assertEqual(doc["device"]["domain"], "contoso.com")
        self.assertEqual(doc["device"]["os"]["type"], "Windows")
        self.assertEqual(doc["src_endpoint"]["ip"], "10.0.0.5")
        self.assertEqual(doc["dst_endpoint"]["ip"], "10.0.0.9")
        self.assertEqual(doc["dst_endpoint"]["port"], 443)
        self.assertEqual(doc["process"]["pid"], 4242)
        self.assertEqual(doc["process"]["name"], "notepad.exe")
        self.assertEqual(doc["severity_id"], _evtx.OCSF_SEVERITY_ID_HIGH)
        self.assertIn("evtx_event_data", doc["unmapped"])
        self.assertIn("evtx_raw", doc)

    def test_4624_baseline_does_not_clobber_target_actor(self) -> None:
        """Auth converters keep Target as actor; baseline only fills gaps."""
        doc = _evtx.evtx_to_ocsf(_fx.raw_4624_network())
        self.assertEqual(doc["actor"]["user"]["name"], "jdoe")
        self.assertEqual(doc["actor"]["user"]["domain"], "example")
        self.assertEqual(doc["device"]["os"]["type"], "Windows")
        self.assertEqual(doc["actor"]["session"]["uid"], "0x1a2b3c")

    def test_generic_1008_includes_global_metadata_and_evtx_system(self) -> None:
        """All EVTX paths get metadata.* from Event.System + unmapped.evtx_system."""
        ev = {
            "Event": {
                "System": {
                    "Channel": "Application",
                    "Computer": "HOST",
                    "EventID": 1001,
                    "EventRecordID": 42,
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                    "Provider": {"#attributes": {"Name": "Application Error"}},
                },
                "EventData": {"Data": "x"},
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_EVENT_LOG_ACTIVITY)
        meta = doc["metadata"]
        self.assertEqual(meta["event_code"], "1001")
        self.assertEqual(meta["log_name"], "Application")
        self.assertEqual(meta["log_source"], "Microsoft-Windows-EVTX/Application")
        self.assertEqual(meta["log_provider"], "Application Error")
        self.assertEqual(meta["original_event_uid"], "42")
        self.assertEqual(meta["log_format"], "json")
        self.assertIn("evtx_system", doc["unmapped"])
        self.assertEqual(doc["unmapped"]["evtx_system"]["event_record_id"], 42)

    def test_log_provider_defaults_to_windows_when_system_provider_missing(self) -> None:
        ev = {
            "Event": {
                "System": {
                    "Channel": "Application",
                    "Computer": "HOST",
                    "EventID": 1001,
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                },
                "EventData": {},
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertEqual(doc["metadata"]["log_provider"], "Windows")

    def test_security_eventdata_provider_name_fills_log_provider(self) -> None:
        """EventData Provider_Name maps to metadata.log_provider when System had no provider (fallback Windows)."""
        ev = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "HOST",
                    "EventID": 4624,
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                },
                "EventData": {"Provider_Name": "CustomAudit"},
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertEqual(doc["metadata"]["log_provider"], "CustomAudit")


class EvtxEndpointIpValidationTest(unittest.TestCase):
    """Invalid src_endpoint.ip values are dropped before Elasticsearch indexing."""

    def test_valid_ipv4_preserved(self) -> None:
        self.assertEqual(_evtx._normalize_endpoint_ip("10.0.0.5"), "10.0.0.5")

    def test_ipv4_mapped_ipv6_hex_pairs(self) -> None:
        self.assertEqual(
            _evtx._normalize_endpoint_ip("::ffff:172.16.66.1"),
            "::ffff:ac10:4201",
        )

    def test_localhost_and_placeholders_rejected(self) -> None:
        for value in ("-", "", "N/A", "::1", "127.0.0.1", "localhost"):
            with self.subTest(value=value):
                self.assertIsNone(_evtx._normalize_endpoint_ip(value))

    def test_invalid_ip_rejected(self) -> None:
        self.assertIsNone(_evtx._normalize_endpoint_ip("not-an-ip"))
        self.assertIsNone(_evtx._normalize_endpoint_ip("999.999.999.999"))

    def test_4624_omits_invalid_ip(self) -> None:
        ev = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "EventID": 4624,
                    "Computer": "HOST.example.com",
                    "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
                },
                "EventData": {
                    "TargetUserName": "user1",
                    "TargetDomainName": "EXAMPLE",
                    "IpAddress": "bogus-hostname",
                    "LogonType": "3",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertNotIn("src_endpoint", doc)

    def test_generic_envelope_stores_raw_in_evtx_raw_not_unmapped(self) -> None:
        ev = {
            "Event": {
                "System": {
                    "Channel": "Microsoft-Windows-Store/Operational",
                    "EventID": 1,
                    "Computer": "HOST",
                    "TimeCreated_attributes": {"SystemTime": "2024-01-01T12:00:00Z"},
                },
                "EventData": {"Message": "test"},
            }
        }
        doc = _evtx.evtx_to_ocsf(ev)
        self.assertIn("evtx_raw", doc)
        self.assertEqual(doc["evtx_raw"], ev)
        unmapped = doc.get("unmapped") or {}
        self.assertNotIn("raw_evtx_event", unmapped)


if __name__ == "__main__":
    unittest.main()


# Import tier1 fixtures for extended coverage
from processor.parsers.evtx import tier1_fixtures as _fx  # noqa: E402
from processor.parsers.evtx.validate_evtx_ocsf import validate_ocsf_record  # noqa: E402


class EvtxTier1DispatchTest(unittest.TestCase):
    """Tier 1 channel+event_id dispatch matrix."""

    def test_4625_failed_logon(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4625())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertEqual(doc["disposition_id"], _evtx.OCSF_DISPOSITION_ID_FAILURE)
        self.assertEqual(doc["logon_type_id"], 3)

    def test_4634_logoff(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4634())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertEqual(doc["activity_id"], _evtx.OCSF_ACTIVITY_ID_LOGOFF)

    def test_4648_explicit_credentials(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4648())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertEqual(doc["activity_id"], _evtx.OCSF_ACTIVITY_ID_OTHER)

    def test_4697_service_install_security(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4697())
        self.assertEqual(doc["class_uid"], 201004)
        self.assertIn("win_service", doc)
        self.assertEqual(doc["win_service"]["name"], "BadSvc")

    def test_7045_service_install_system(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_7045())
        self.assertEqual(doc["class_uid"], 201004)
        self.assertEqual(doc["win_service"]["cmd_line"], "C:\\temp\\evil.exe")

    def test_104_system_channel(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_104())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertEqual(doc["metadata"]["log_name"], "System")

    def test_1102_security_log_cleared(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_1102())
        self.assertEqual(doc["metadata"]["event_code"], "1102")
        self.assertEqual(doc["unmapped"]["cleared_log_channel"], "Security")
        self.assertIn("cleared the Security Event Log", doc.get("message") or "")
        self.assertEqual(doc["resources"][0]["desc"], doc["message"])
        # Clearer identity is SubjectUserSid → actor.user.uid
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["actor"]["user"]["name"], "admin")
        self.assertEqual(doc["actor"]["user"]["domain"], "EXAMPLE")
        self.assertEqual(doc["actor"]["user"]["type_id"], 1)
        self.assertEqual(doc["actor"]["session"]["uid"], "0x1a2b3c")
        self.assertEqual(doc["user"]["name"], "admin")
        self.assertEqual(doc["user"]["domain"], "EXAMPLE")
        self.assertEqual(doc["unmapped"]["logon_id"], "0x1a2b3c")
        self.assertEqual(doc["unmapped"]["cleared_log_channel"], "Security")
        self.assertEqual(doc["resources"][0]["name"], "Security")
        self.assertEqual(doc["device"]["hostname"], "HOST01")
        self.assertEqual(doc["device"]["domain"], "example.local")
        self.assertEqual(doc["device"]["os"]["type"], "Windows")
        self.assertEqual(doc["device"]["os"]["type_id"], 100)
        self.assertEqual(doc["metadata"]["sequence"], 107)
        self.assertEqual(doc["severity_id"], _evtx.OCSF_SEVERITY_ID_MEDIUM)

    def test_104_powershell_log_cleared_promotes_actor_uid(self) -> None:
        """System 104 covers PowerShell/Application/etc. clear via Channel field."""
        doc = _evtx.evtx_to_ocsf(_fx.raw_104())
        self.assertEqual(doc["metadata"]["event_code"], "104")
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["actor"]["user"]["name"], "admin")
        self.assertEqual(doc["actor"]["user"]["domain"], "EXAMPLE")
        self.assertEqual(doc["actor"]["session"]["uid"], "0x1a2b3c")
        self.assertEqual(
            doc["unmapped"]["cleared_log_channel"],
            "Microsoft-Windows-PowerShell/Operational",
        )
        self.assertEqual(
            doc["resources"][0]["name"],
            "Microsoft-Windows-PowerShell/Operational",
        )
        self.assertIn("cleared the PowerShell Event Log", doc.get("message") or "")
        self.assertEqual(doc["resources"][0]["desc"], doc["message"])
        self.assertEqual(doc["unmapped"]["logon_id"], "0x1a2b3c")
        self.assertEqual(doc["severity_id"], _evtx.OCSF_SEVERITY_ID_MEDIUM)

    def test_104_application_log_cleared_channel(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_104_application())
        self.assertEqual(doc["unmapped"]["cleared_log_channel"], "Application")
        self.assertEqual(doc["resources"][0]["name"], "Application")
        self.assertIn("cleared the Application Event Log", doc.get("message") or "")
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")

    def test_1100_event_log_service_shutdown(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_1100())
        self.assertEqual(doc["metadata"]["event_code"], "1100")
        self.assertTrue(doc["unmapped"].get("event_log_service_shutdown"))
        self.assertEqual(doc["severity_id"], _evtx.OCSF_SEVERITY_ID_MEDIUM)
        # No Subject SID on 1100
        self.assertNotIn("uid", (doc.get("actor") or {}).get("user") or {})

    def test_104_promotes_sid_and_logon_id(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_104())
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["unmapped"]["logon_id"], "0x1a2b3c")
        self.assertEqual(doc["device"]["name"], "HOST01.example.local")

    def test_ts_21_rdp_session(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_ts_21())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_RDP_CONNECT)

    def test_ts_24_disconnect(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_ts_24())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)

    def test_ts_40_disconnect_reason(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_ts_40())
        self.assertEqual(doc["unmapped"].get("rdp_disconnect_reason"), 12)

    def test_1149_remote_connection_manager(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_1149_rcm())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)
        self.assertEqual(doc["src_endpoint"]["ip"], "203.0.113.10")
        self.assertEqual(doc["dst_endpoint"]["hostname"], "HOST01")
        self.assertEqual(doc["unmapped"]["rdp_role"], "server")
        self.assertIn("RDP logon from 203.0.113.10 to HOST01", doc["message"])

    def test_rdpclient_1024_src_host_dst_server(self) -> None:
        """Outbound RDPClient: src=initiating Computer, dst=Server Name Value."""
        raw_path = (
            Path(__file__).resolve().parent
            / "event_dossiers"
            / "1024"
            / "sample_rdpclient_1024_raw.json"
        )
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_RDP_CONNECT)
        self.assertEqual(doc["category_uid"], _evtx.OCSF_CATEGORY_UID_NETWORK)
        self.assertEqual(doc["src_endpoint"]["hostname"], "WS-01")
        self.assertEqual(doc["src_endpoint"]["name"], "WS-01.contoso.com")
        self.assertEqual(doc["dst_endpoint"]["ip"], "10.0.0.22")
        self.assertEqual(doc["unmapped"]["rdp_role"], "client")
        self.assertEqual(doc["unmapped"]["rdp_server"], "10.0.0.22")
        self.assertEqual(doc["unmapped"]["evtx_system"]["keywords"], "0x4000000000000000")
        self.assertNotIn("disposition_id", doc)
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")

        raw["Event"]["EventData"]["Value"] = "rdp-target.contoso.com"
        host_doc = _evtx.evtx_to_ocsf(raw)
        self.assertNotIn("ip", host_doc["dst_endpoint"])
        self.assertEqual(host_doc["dst_endpoint"]["hostname"], "rdp-target")
        self.assertEqual(host_doc["dst_endpoint"]["name"], "rdp-target.contoso.com")

    def test_missing_time_no_fabricated_source_time(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_missing_time())
        self.assertNotIn("time", doc)
        self.assertEqual(doc["unmapped"]["time_status"], "missing")

    def test_invalid_time_sets_time_status_invalid(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_invalid_time())
        self.assertNotIn("time", doc)
        self.assertEqual(doc["unmapped"]["time_status"], "invalid")

    def test_4647_user_initiated_logoff(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4647())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertEqual(doc["activity_id"], _evtx.OCSF_ACTIVITY_ID_LOGOFF)

    def test_4624_rdp_fixture(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4624_rdp())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_RDP_ACTIVITY)

    def test_4624_promotes_sid_and_logon_id(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4624_network())
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertEqual(doc["unmapped"]["logon_id"], "0x1a2b3c")

    def test_4627_group_membership(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4627())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_AUTHENTICATION)
        self.assertIn("S-1-5-21-111-222-333-512", doc["unmapped"]["group_sids"])
        self.assertIn("Domain Admins", doc["unmapped"]["group_names"])

    def test_4672_privilege_list(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_4672())
        self.assertIn("SeDebugPrivilege", doc["unmapped"]["privilege_names"])
        self.assertEqual(doc["unmapped"]["logon_id"], "0x1a2b3c")
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")

    def test_placeholder_sid_not_promoted(self) -> None:
        raw = _fx.raw_4624_network()
        raw["Event"]["EventData"]["TargetUserSid"] = "S-1-0-0"
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertNotIn("uid", doc.get("actor", {}).get("user", {}))

    def test_event_data_named_data_array_preserves_all_fields(self) -> None:
        raw_path = _DOSSIER_ROOT / "4798" / "sample_4798_named_data_raw.json"
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        data = _evtx._event_data(raw)
        for key in (
            "SubjectUserName",
            "TargetUserName",
            "CallerProcessName",
            "CallerProcessId",
            "SubjectLogonId",
        ):
            self.assertIn(key, data)
        self.assertIn("_data_raw", data)
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["metadata"]["event_code"], "4798")
        self.assertEqual(doc["actor"]["user"]["name"], "alice")
        self.assertEqual(doc["user"]["name"], "bob")
        self.assertEqual(doc["actor"]["session"]["uid"], "0xabc123")
        proc_path = (doc.get("process") or {}).get("file", {}).get("path") or ""
        self.assertIn("SharpHound.exe", proc_path)

    def test_4798_subject_target_and_caller_process(self) -> None:
        raw = json.loads(
            (_DOSSIER_ROOT / "4798" / "sample_4798_raw.json").read_text(encoding="utf-8")
        )
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_EVENT_LOG_ACTIVITY)
        self.assertEqual(doc["actor"]["user"]["name"], "alice")
        self.assertEqual(doc["user"]["name"], "administrator")
        self.assertEqual(doc["user"]["uid"], "S-1-5-21-111-222-333-500")
        self.assertEqual(doc["actor"]["session"]["uid"], "0xabc123")
        self.assertEqual(doc["process"]["name"], "explorer.exe")
        self.assertEqual(doc["process"]["pid"], 0x1938)
        self.assertIn("enumerated", doc.get("message") or "")
        self.assertIn("Administrator's local groups", doc.get("message") or "")
        self.assertIn("explorer.exe", doc.get("message") or "")

    def test_5379_credential_target_and_count(self) -> None:
        raw = json.loads(
            (_DOSSIER_ROOT / "5379" / "sample_5379_raw.json").read_text(encoding="utf-8")
        )
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["metadata"]["event_code"], "5379")
        self.assertEqual(
            doc["unmapped"]["credential_target"],
            "WindowsLive:target=virtualapp/didlogical",
        )
        self.assertEqual(doc["unmapped"]["count_of_credentials_returned"], 1)
        self.assertTrue(doc["unmapped"]["credential_read_succeeded"])
        self.assertIn(
            "successfully read 1 credential from Credential Manager", doc.get("message") or ""
        )
        self.assertEqual(doc["resources"][0]["name"], "WindowsLive:target=virtualapp/didlogical")
        self.assertEqual(doc["process"]["pid"], 4242)
        self.assertEqual(doc["actor"]["session"]["uid"], "0xabc123")

    def test_tier1_preserves_evtx_event_data_and_system(self) -> None:
        tier1_raw = [
            _fx.raw_4624_network(),
            _fx.raw_4624_rdp(),
            _fx.raw_4625(),
            _fx.raw_4627(),
            _fx.raw_4634(),
            _fx.raw_4647(),
            _fx.raw_4648(),
            _fx.raw_4672(),
            _fx.raw_4697(),
            _fx.raw_7045(),
            _fx.raw_104(),
            _fx.raw_1102(),
            _fx.raw_ts_21(),
            _fx.raw_ts_24(),
            _fx.raw_ts_40(),
            _fx.raw_1149_rcm(),
        ]
        for raw in tier1_raw:
            doc = _evtx.evtx_to_ocsf(raw)
            unmapped = doc.get("unmapped") or {}
            self.assertIn("evtx_event_data", unmapped, msg=str(doc.get("metadata")))
            self.assertIn("evtx_system", unmapped, msg=str(doc.get("metadata")))

    def test_tier1_fixtures_pass_shape_validation(self) -> None:
        fixtures = [
            _fx.raw_4624_network(),
            _fx.raw_4624_rdp(),
            _fx.raw_4625(),
            _fx.raw_4627(),
            _fx.raw_4634(),
            _fx.raw_4647(),
            _fx.raw_4648(),
            _fx.raw_4672(),
            _fx.raw_4697(),
            _fx.raw_7045(),
            _fx.raw_104(),
            _fx.raw_1102(),
            _fx.raw_ts_21(),
            _fx.raw_ts_24(),
            _fx.raw_ts_40(),
            _fx.raw_1149_rcm(),
            _fx.raw_generic_1008(),
            _fx.raw_powershell_4104_userid(),
            _fx.raw_powershell_4103_context(),
            _fx.raw_powershell_400_user_blob(),
            _fx.raw_defender_1116(),
        ]
        for raw in fixtures:
            doc = _evtx.evtx_to_ocsf(raw)
            errs = validate_ocsf_record(doc, strict=True)
            self.assertEqual(
                errs, [], msg=f"errors for {doc.get('metadata', {}).get('event_code')}: {errs}"
            )

    def test_7045_extracts_account_name_actor(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_7045())
        self.assertIn("actor", doc)
        self.assertEqual(doc["actor"]["user"]["name"], "localsystem")

    def test_4104_userid_extracted_on_generic_envelope(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_powershell_4104_userid())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_SCRIPT_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_SCRIPT_EXECUTE)
        self.assertIn("actor", doc)
        self.assertEqual(doc["actor"]["user"]["name"], "jdoe")
        self.assertEqual(doc["actor"]["user"]["domain"], "example")
        self.assertEqual(doc["user"]["name"], "jdoe")
        self.assertEqual(doc["script"]["script_content"], "Get-Process")
        self.assertEqual(doc["script"]["uid"], "11111111-2222-3333-4444-555555555555")

    def test_4103_context_info_user_extracted(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_powershell_4103_context())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_SCRIPT_ACTIVITY)
        self.assertIn("actor", doc)
        self.assertEqual(doc["actor"]["user"]["name"], "admin")
        self.assertEqual(doc["actor"]["user"]["domain"], "example")
        self.assertEqual(doc["script"]["script_content"], "CommandStarted")

    def test_400_data_blob_user_extracted(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_powershell_400_user_blob())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_PROCESS_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_PROCESS_LAUNCH)
        self.assertIn("actor", doc)
        self.assertEqual(doc["actor"]["user"]["name"], "psuser")
        self.assertEqual(doc["actor"]["user"]["domain"], "example")
        self.assertEqual(doc["process"]["command_line"], "powershell.exe")
        self.assertEqual(doc["unmapped"]["ps_host_id"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")

    def test_403_engine_terminate(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_powershell_403())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_PROCESS_ACTIVITY)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_PROCESS_TERMINATE)
        self.assertEqual(doc["activity_id"], 2)

    def test_600_provider_load(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_powershell_600())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_SCRIPT_ACTIVITY)
        self.assertEqual(doc["unmapped"]["provider_name"], "Registry")
        self.assertIn("ps_session_key", doc["unmapped"])

    def test_1116_defender_detection(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_defender_1116())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_DETECTION_FINDING)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_DETECTION_CREATE)
        self.assertEqual(doc["actor"]["user"]["name"], "jdoe")
        self.assertEqual(doc["actor"]["user"]["domain"], "example")
        self.assertEqual(doc["finding_info"]["title"], "Trojan:Win32/Example.A")
        self.assertEqual(doc["file"]["path"], "C:\\Users\\jdoe\\malware.exe")

    def test_1117_defender_remediation(self) -> None:
        doc = _evtx.evtx_to_ocsf(_fx.raw_defender_1117())
        self.assertEqual(doc["class_uid"], _evtx.OCSF_CLASS_UID_DETECTION_FINDING)
        self.assertEqual(doc["type_uid"], _evtx.OCSF_TYPE_UID_DETECTION_UPDATE)
        self.assertEqual(doc["unmapped"]["defender_action"], "Quarantine")

    def test_placeholder_user_not_extracted(self) -> None:
        raw = _fx.raw_4624_network()
        raw["Event"]["EventData"]["TargetUserName"] = "-"
        # Clear SID so only username-derived actor would apply
        raw["Event"]["EventData"].pop("TargetUserSid", None)
        doc = _evtx.evtx_to_ocsf(raw)
        actor = doc.get("actor") or {}
        self.assertNotIn("user", actor)
        # Baseline may still attach session from TargetLogonId.
        self.assertEqual((actor.get("session") or {}).get("uid"), "0x1a2b3c")

    def test_sid_only_actor_when_username_placeholder(self) -> None:
        raw = _fx.raw_4624_network()
        raw["Event"]["EventData"]["TargetUserName"] = "-"
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["actor"]["user"]["uid"], "S-1-5-21-111-222-333-1001")
        self.assertNotIn("name", doc["actor"]["user"])

    def test_document_id_deterministic(self) -> None:
        raw = _fx.raw_4624_network()
        doc = _evtx.evtx_to_ocsf(raw)
        id1 = _evtx.compute_evtx_document_id(doc, "case1", "sys1", raw)
        id2 = _evtx.compute_evtx_document_id(doc, "case1", "sys1", raw)
        self.assertEqual(id1, id2)


_DOSSIER_ROOT = Path(__file__).resolve().parent / "event_dossiers"

_GOLDEN_DOSSIER_PAIRS = [
    ("4624", "sample_4624_raw.json", "sample_4624_ocsf.json"),
    ("4624_rdp", "sample_4624_rdp_raw.json", "sample_4624_rdp_ocsf.json"),
    ("4625", "sample_4625_raw.json", "sample_4625_ocsf.json"),
    ("4627", "sample_4627_raw.json", "sample_4627_ocsf.json"),
    ("4634", "sample_4634_raw.json", "sample_4634_ocsf.json"),
    ("4647", "sample_4647_raw.json", "sample_4647_ocsf.json"),
    ("4648", "sample_4648_raw.json", "sample_4648_ocsf.json"),
    ("4672", "sample_4672_raw.json", "sample_4672_ocsf.json"),
    ("4798", "sample_4798_raw.json", "sample_4798_ocsf.json"),
    ("5379", "sample_5379_raw.json", "sample_5379_ocsf.json"),
    ("4697", "sample_4697_raw.json", "sample_4697_ocsf.json"),
    ("4946", "sample_4946_raw.json", "sample_4946_ocsf.json"),
    ("4947", "sample_4947_raw.json", "sample_4947_ocsf.json"),
    ("4948", "sample_4948_raw.json", "sample_4948_ocsf.json"),
    ("4950", "sample_4950_raw.json", "sample_4950_ocsf.json"),
    ("7045", "sample_7045_raw.json", "sample_7045_ocsf.json"),
    ("104", "sample_104_raw.json", "sample_104_ocsf.json"),
    ("1102", "sample_1102_raw.json", "sample_1102_ocsf.json"),
    ("21", "sample_ts_21_raw.json", "sample_ts_21_ocsf.json"),
    ("24", "sample_ts_24_raw.json", "sample_ts_24_ocsf.json"),
    ("40", "sample_ts_40_raw.json", "sample_ts_40_ocsf.json"),
    ("1149", "sample_1149_rcm_raw.json", "sample_1149_rcm_ocsf.json"),
    ("1024", "sample_rdpclient_1024_raw.json", "sample_rdpclient_1024_ocsf.json"),
    ("1008", "sample_generic_1008_raw.json", "sample_generic_1008_ocsf.json"),
    ("4104", "sample_powershell_4104_raw.json", "sample_powershell_4104_ocsf.json"),
    ("1116", "sample_defender_1116_raw.json", "sample_defender_1116_ocsf.json"),
]


class EvtxGoldenDossierTest(unittest.TestCase):
    """Golden fixture dossiers must match evtx_to_ocsf output."""

    def test_golden_dossiers_match_converter(self) -> None:
        for folder, raw_name, ocsf_name in _GOLDEN_DOSSIER_PAIRS:
            raw_path = _DOSSIER_ROOT / folder / raw_name
            ocsf_path = _DOSSIER_ROOT / folder / ocsf_name
            with self.subTest(folder=folder):
                raw = json.loads(raw_path.read_text(encoding="utf-8"))
                expected = json.loads(ocsf_path.read_text(encoding="utf-8"))
                doc = _evtx.evtx_to_ocsf(raw)
                self.assertEqual(doc, expected)

    def test_golden_ocsf_files_pass_validation(self) -> None:
        for folder, _raw_name, ocsf_name in _GOLDEN_DOSSIER_PAIRS:
            ocsf_path = _DOSSIER_ROOT / folder / ocsf_name
            with self.subTest(folder=folder):
                doc = json.loads(ocsf_path.read_text(encoding="utf-8"))
                errs = validate_ocsf_record(doc, strict=True)
                self.assertEqual(errs, [], msg=f"{folder}: {errs}")


class EvtxTimestampPrecisionTest(unittest.TestCase):
    """OCSF time is Unix ms; 100 ns and microsecond SystemTime strings agree."""

    def test_nanos_and_micros_systemtime_same_unix_ms(self) -> None:
        base = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "WS-01",
                    "EventID": 4624,
                    "Provider_attributes": {"Name": "Microsoft-Windows-Security-Auditing"},
                    "TimeCreated_attributes": {"SystemTime": "2024-01-02T10:51:26.681640Z"},
                },
                "EventData": {"LogonType": "3", "TargetUserName": "alice"},
            }
        }
        micros = _evtx.evtx_to_ocsf(base)
        base["Event"]["System"]["TimeCreated_attributes"]["SystemTime"] = (
            "2024-01-02T10:51:26.681640800Z"
        )
        nanos = _evtx.evtx_to_ocsf(base)
        self.assertEqual(micros["time"], nanos["time"])
        self.assertIsNotNone(micros["time"])

    def test_omitted_null_eventdata_still_maps(self) -> None:
        """Missing optional placeholders must not break EventData mapping."""
        with_null = {
            "Event": {
                "System": {
                    "Channel": "System",
                    "Computer": "WS-01",
                    "EventID": 1,
                    "TimeCreated_attributes": {"SystemTime": "2024-01-02T10:00:00Z"},
                },
                "EventData": {"Binary": None, "Data": None},
            }
        }
        without = {
            "Event": {
                "System": with_null["Event"]["System"],
                "EventData": {},
            }
        }
        a = _evtx.evtx_to_ocsf(with_null)
        b = _evtx.evtx_to_ocsf(without)
        self.assertEqual(a["time"], b["time"])


class EvtxProcessActivityPromotionTest(unittest.TestCase):
    """Security 4688/4689 and Sysmon 1/5 emit OCSF Process Activity (1007)."""

    def test_4688_emits_process_launch_1007(self) -> None:
        raw = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "WS-01.corp.local",
                    "EventID": 4688,
                    "Provider_attributes": {"Name": "Microsoft-Windows-Security-Auditing"},
                    "TimeCreated_attributes": {"SystemTime": "2026-01-15T12:00:00Z"},
                },
                "EventData": {
                    "SubjectUserSid": "S-1-5-21-1-2-3-1001",
                    "SubjectUserName": "alice",
                    "SubjectDomainName": "CORP",
                    "TargetUserSid": "S-1-0-0",
                    "TargetUserName": "-",
                    "TargetDomainName": "-",
                    "NewProcessId": "0x1a4",
                    "NewProcessName": r"C:\Windows\System32\cmd.exe",
                    "TokenElevationType": "%%1938",
                    "ProcessId": "0x100",
                    "ParentProcessName": r"C:\Windows\explorer.exe",
                    "CommandLine": "cmd.exe /c whoami",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], 1007)
        self.assertEqual(doc["type_uid"], 100701)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["process"]["name"], "cmd.exe")
        self.assertEqual(doc["process"]["file"]["path"], r"C:\Windows\System32\cmd.exe")
        self.assertEqual(doc["process"]["pid"], 0x1A4)
        self.assertEqual(doc["process"]["cmd_line"], "cmd.exe /c whoami")
        self.assertEqual(doc["process"]["parent_process"]["pid"], 0x100)
        self.assertEqual(doc["process"]["parent_process"]["name"], "explorer.exe")
        self.assertEqual(doc["unmapped"]["token_elevation_type"], "%%1938")
        self.assertEqual(validate_ocsf_record(doc, strict=True), [])

    def test_4689_emits_process_terminate_1007(self) -> None:
        raw = {
            "Event": {
                "System": {
                    "Channel": "Security",
                    "Computer": "WS-01",
                    "EventID": 4689,
                    "TimeCreated_attributes": {"SystemTime": "2026-01-15T12:05:00Z"},
                },
                "EventData": {
                    "SubjectUserSid": "S-1-5-21-1-2-3-1001",
                    "SubjectUserName": "alice",
                    "SubjectDomainName": "CORP",
                    "ProcessId": "0x1a4",
                    "ProcessName": r"C:\Windows\System32\cmd.exe",
                    "Status": "0x0",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], 1007)
        self.assertEqual(doc["type_uid"], 100702)
        self.assertEqual(doc["activity_id"], 2)
        self.assertEqual(doc["process"]["pid"], 0x1A4)
        self.assertEqual(doc["process"]["name"], "cmd.exe")
        self.assertEqual(doc["unmapped"]["exit_status"], "0x0")
        self.assertEqual(validate_ocsf_record(doc, strict=True), [])

    def test_sysmon_1_emits_process_launch_with_hashes_and_parent(self) -> None:
        sha256 = "a" * 64
        sha1 = "b" * 40
        md5 = "c" * 32
        raw = {
            "Event": {
                "System": {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WS-01",
                    "EventID": 1,
                    "TimeCreated_attributes": {"SystemTime": "2026-01-15T12:10:00Z"},
                },
                "EventData": {
                    "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
                    "ProcessId": "4321",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "OriginalFileName": "PowerShell.EXE",
                    "Company": "Microsoft Corporation",
                    "CommandLine": "powershell.exe -enc SQBFAFgA",
                    "CurrentDirectory": r"C:\Users\alice\\",
                    "User": r"CORP\alice",
                    "IntegrityLevel": "High",
                    "Hashes": f"MD5={md5},SHA1={sha1},SHA256={sha256}",
                    "ParentProcessGuid": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                    "ParentProcessId": "1234",
                    "ParentImage": r"C:\Windows\System32\cmd.exe",
                    "ParentCommandLine": "cmd.exe",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], 1007)
        self.assertEqual(doc["type_uid"], 100701)
        self.assertEqual(doc["activity_id"], 1)
        self.assertEqual(doc["process"]["pid"], 4321)
        self.assertEqual(doc["process"]["uid"], "{11111111-2222-3333-4444-555555555555}")
        self.assertEqual(doc["process"]["name"], "powershell.exe")
        self.assertEqual(doc["process"]["file"]["company_name"], "Microsoft Corporation")
        self.assertEqual(len(doc["process"]["file"]["hashes"]), 3)
        self.assertEqual(doc["process"]["file"]["hashes"][2]["algorithm"], "SHA-256")
        self.assertEqual(doc["process"]["file"]["hashes"][2]["value"], sha256)
        self.assertEqual(doc["process"]["parent_process"]["pid"], 1234)
        self.assertEqual(doc["process"]["parent_process"]["name"], "cmd.exe")
        self.assertEqual(doc["unmapped"]["original_file_name"], "PowerShell.EXE")
        self.assertEqual(doc["unmapped"]["integrity_level"], "High")
        self.assertEqual(validate_ocsf_record(doc, strict=True), [])

    def test_sysmon_5_emits_process_terminate_1007(self) -> None:
        raw = {
            "Event": {
                "System": {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WS-01",
                    "EventID": 5,
                    "TimeCreated_attributes": {"SystemTime": "2026-01-15T12:12:00Z"},
                },
                "EventData": {
                    "ProcessGuid": "{11111111-2222-3333-4444-555555555555}",
                    "ProcessId": "4321",
                    "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    "User": r"CORP\alice",
                },
            }
        }
        doc = _evtx.evtx_to_ocsf(raw)
        self.assertEqual(doc["class_uid"], 1007)
        self.assertEqual(doc["type_uid"], 100702)
        self.assertEqual(doc["activity_id"], 2)
        self.assertEqual(doc["process"]["pid"], 4321)
        self.assertEqual(doc["process"]["name"], "powershell.exe")
        self.assertEqual(validate_ocsf_record(doc, strict=True), [])

    def _sysmon_event(self, event_id: int, event_data: dict) -> dict:
        return {
            "Event": {
                "System": {
                    "Channel": "Microsoft-Windows-Sysmon/Operational",
                    "Computer": "WS-01",
                    "EventID": event_id,
                    "TimeCreated_attributes": {"SystemTime": "2026-01-15T12:15:00Z"},
                },
                "EventData": event_data,
            }
        }

    def test_sysmon_3_network_connection_4001(self) -> None:
        doc = _evtx.evtx_to_ocsf(
            self._sysmon_event(
                3,
                {
                    "Image": r"C:\Windows\System32\curl.exe",
                    "ProcessId": "900",
                    "User": r"CORP\alice",
                    "Protocol": "TCP",
                    "Initiated": "true",
                    "SourceIp": "10.0.0.5",
                    "SourcePort": "54321",
                    "DestinationIp": "93.184.216.34",
                    "DestinationPort": "443",
                },
            )
        )
        self.assertEqual((doc["class_uid"], doc["type_uid"], doc["activity_id"]), (4001, 400101, 1))
        self.assertEqual(doc["connection_info"]["protocol_name"], "tcp")
        self.assertEqual(doc["connection_info"]["direction_id"], 2)
        self.assertEqual(doc["dst_endpoint"]["ip"], "93.184.216.34")
        self.assertEqual(validate_ocsf_record(doc, strict=True), [])

    def test_sysmon_6_7_8_10_25_process_activities_1007(self) -> None:
        d6 = _evtx.evtx_to_ocsf(
            self._sysmon_event(6, {"ImageLoaded": r"C:\Windows\System32\drivers\evil.sys", "Signed": "false", "Hashes": f"SHA256={'a'*64}"})
        )
        self.assertEqual((d6["class_uid"], d6["type_uid"], d6["activity_id"]), (1007, 100702, 2))
        self.assertEqual(validate_ocsf_record(d6, strict=True), [])

        d7 = _evtx.evtx_to_ocsf(
            self._sysmon_event(7, {"Image": r"C:\app.exe", "ProcessId": "500", "ImageLoaded": r"C:\evil.dll", "Company": "Acme"})
        )
        self.assertEqual((d7["class_uid"], d7["type_uid"], d7["activity_name"]), (1007, 100799, "Load"))
        self.assertEqual(validate_ocsf_record(d7, strict=True), [])

        d8 = _evtx.evtx_to_ocsf(
            self._sysmon_event(8, {"SourceImage": r"C:\inj.exe", "SourceProcessId": "111", "TargetImage": r"C:\lsass.exe", "TargetProcessId": "600", "StartAddress": "0x1000"})
        )
        self.assertEqual((d8["class_uid"], d8["type_uid"], d8["activity_id"]), (1007, 100704, 4))
        self.assertEqual(d8["actor"]["process"]["name"], "inj.exe")
        self.assertEqual(d8["process"]["name"], "lsass.exe")
        self.assertEqual(validate_ocsf_record(d8, strict=True), [])

        d10 = _evtx.evtx_to_ocsf(
            self._sysmon_event(10, {"SourceImage": r"C:\dump.exe", "SourceProcessId": "222", "TargetImage": r"C:\lsass.exe", "TargetProcessId": "600", "GrantedAccess": "0x1010"})
        )
        self.assertEqual((d10["class_uid"], d10["type_uid"], d10["activity_name"]), (1007, 100799, "Access"))
        self.assertEqual(d10["unmapped"]["granted_access"], "0x1010")
        self.assertEqual(validate_ocsf_record(d10, strict=True), [])

        d25 = _evtx.evtx_to_ocsf(
            self._sysmon_event(25, {"Image": r"C:\hollow.exe", "ProcessId": "777", "Type": "Image is replaced"})
        )
        self.assertEqual((d25["class_uid"], d25["type_uid"], d25["activity_id"]), (1007, 100704, 4))
        self.assertEqual(d25["unmapped"]["tamper_type"], "Image is replaced")
        self.assertEqual(validate_ocsf_record(d25, strict=True), [])

    def test_sysmon_file_registry_dns_activities(self) -> None:
        d11 = _evtx.evtx_to_ocsf(self._sysmon_event(11, {"Image": r"C:\a.exe", "ProcessId": "10", "TargetFilename": r"C:\temp\drop.bin"}))
        self.assertEqual((d11["class_uid"], d11["type_uid"], d11["activity_id"]), (1001, 100101, 1))
        self.assertEqual(validate_ocsf_record(d11, strict=True), [])

        d15 = _evtx.evtx_to_ocsf(self._sysmon_event(15, {"Image": r"C:\a.exe", "TargetFilename": r"C:\temp\drop.bin:Zone.Identifier"}))
        self.assertEqual((d15["class_uid"], d15["type_uid"], d15["activity_id"]), (1001, 100103, 3))
        self.assertEqual(validate_ocsf_record(d15, strict=True), [])

        d23 = _evtx.evtx_to_ocsf(self._sysmon_event(23, {"Image": r"C:\a.exe", "TargetFilename": r"C:\temp\drop.bin"}))
        self.assertEqual((d23["class_uid"], d23["type_uid"], d23["activity_id"]), (1001, 100104, 4))
        self.assertEqual(validate_ocsf_record(d23, strict=True), [])

        d12 = _evtx.evtx_to_ocsf(self._sysmon_event(12, {"EventType": "DeleteKey", "Image": r"C:\reg.exe", "TargetObject": r"HKLM\SOFTWARE\Foo"}))
        self.assertEqual((d12["class_uid"], d12["type_uid"], d12["activity_id"]), (201001, 20100104, 4))
        self.assertEqual(validate_ocsf_record(d12, strict=True), [])

        d13 = _evtx.evtx_to_ocsf(self._sysmon_event(13, {"EventType": "SetValue", "Image": r"C:\ps.exe", "TargetObject": r"HKLM\Run\Evil", "Details": "cmd.exe"}))
        self.assertEqual((d13["class_uid"], d13["type_uid"], d13["activity_id"]), (201001, 20100103, 3))
        self.assertEqual(d13["reg_value"]["data"], "cmd.exe")
        self.assertEqual(validate_ocsf_record(d13, strict=True), [])

        d14 = _evtx.evtx_to_ocsf(self._sysmon_event(14, {"EventType": "RenameKey", "Image": r"C:\reg.exe", "TargetObject": r"HKLM\Old", "NewName": r"HKLM\New"}))
        self.assertEqual((d14["class_uid"], d14["type_uid"], d14["activity_id"]), (201001, 20100105, 5))
        self.assertEqual(validate_ocsf_record(d14, strict=True), [])

        d22 = _evtx.evtx_to_ocsf(self._sysmon_event(22, {"Image": r"C:\curl.exe", "ProcessId": "900", "QueryName": "example.com", "QueryStatus": "0"}))
        self.assertEqual((d22["class_uid"], d22["type_uid"], d22["activity_id"]), (4003, 400301, 1))
        self.assertEqual(d22["query"]["hostname"], "example.com")
        self.assertEqual(validate_ocsf_record(d22, strict=True), [])
