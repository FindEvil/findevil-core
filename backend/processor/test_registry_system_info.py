"""Unit tests for Windows registry domain/workgroup and architecture extraction."""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from unittest.mock import MagicMock

from django.test import SimpleTestCase, TestCase

from processor.models import Organization, System
from processor.registry_info_parser import (
    WindowsSystemInfoParser,
    backfill_system_info_from_es,
    decode_lsa_unicode_string,
    domain_from_distinguished_name,
    normalize_os_architecture,
    sanitize_registry_text,
)


class _FakeValue:
    def __init__(self, name: str, data):
        self._name = name
        self._data = data

    def name(self) -> str:
        return self._name

    def data(self):
        return self._data


class _FakeKey:
    def __init__(
        self,
        name: str,
        values: dict | None = None,
        subkeys: dict | None = None,
        timestamp: datetime | None = None,
    ):
        self._name = name
        self._values = values or {}
        self._subkeys = subkeys or {}
        self._timestamp = timestamp

    def name(self) -> str:
        return self._name

    def values(self):
        return [_FakeValue(k, v) for k, v in self._values.items()]

    def subkeys(self):
        return list(self._subkeys.values())

    def timestamp(self):
        return self._timestamp

    def value(self, name: str):
        if name in self._values:
            return _FakeValue(name, self._values[name])
        raise KeyError(name)


class _FakeYarpKey:
    """Raw YARP hive key: exposes ``last_written_timestamp()`` only (no ``timestamp()``)."""

    def __init__(
        self,
        name: str,
        values: dict | None = None,
        subkeys: dict | None = None,
        timestamp: datetime | None = None,
    ):
        self._name = name
        self._values = values or {}
        self._subkeys = subkeys or {}
        self._timestamp = timestamp

    def name(self) -> str:
        return self._name

    def values(self):
        return [_FakeValue(k, v) for k, v in self._values.items()]

    def subkeys(self):
        return list(self._subkeys.values())

    def last_written_timestamp(self):
        return self._timestamp

    def value(self, name: str):
        if name in self._values:
            return _FakeValue(name, self._values[name])
        raise KeyError(name)


class _FakeHive:
    def __init__(self, root: _FakeKey):
        self._root = root

    def root_key(self) -> _FakeKey:
        return self._root


def _make_lsa_unicode(text: str) -> bytes:
    encoded = text.encode("utf-16le")
    header = struct.pack("<HHI", len(encoded), len(encoded) + 2, 8)
    return header + encoded


def _to_hexdump(raw: bytes) -> str:
    lines = []
    for offset in range(0, len(raw), 16):
        chunk = raw[offset : offset + 16]
        first = " ".join(f"{b:02X}" for b in chunk[:8])
        second = " ".join(f"{b:02X}" for b in chunk[8:])
        hex_part = f"{first}-{second}" if second else first
        lines.append(f"{offset:08X}  {hex_part}  ........")
    return "\n".join(lines)


def _make_parser(
    system_root: _FakeKey | None = None,
    software_root: _FakeKey | None = None,
    security_root: _FakeKey | None = None,
) -> WindowsSystemInfoParser:
    parser = WindowsSystemInfoParser.__new__(WindowsSystemInfoParser)
    parser.raw_folder = None
    parser.system_hive = _FakeHive(system_root) if system_root else None
    parser.software_hive = _FakeHive(software_root) if software_root else None
    parser.security_hive = _FakeHive(security_root) if security_root else None
    parser._system_handles = []
    parser._software_handles = []
    parser._security_handles = []
    return parser


class RegistryHelperTests(SimpleTestCase):
    def test_sanitize_null_bytes(self):
        self.assertEqual(sanitize_registry_text("\x00"), "")
        self.assertEqual(sanitize_registry_text("  contoso.local\x00 "), "contoso.local")
        self.assertEqual(sanitize_registry_text(None), "")

    def test_decode_lsa_unicode_string_bytes_and_hexdump(self):
        raw_wg = _make_lsa_unicode("WORKGROUP")
        self.assertEqual(decode_lsa_unicode_string(raw_wg), "WORKGROUP")
        self.assertEqual(decode_lsa_unicode_string(_to_hexdump(raw_wg)), "WORKGROUP")

        raw_dom = _make_lsa_unicode("CONTOSO")
        self.assertEqual(decode_lsa_unicode_string(raw_dom), "CONTOSO")
        self.assertEqual(decode_lsa_unicode_string(_to_hexdump(raw_dom)), "CONTOSO")
        self.assertEqual(decode_lsa_unicode_string(""), "")

    def test_domain_from_distinguished_name(self):
        self.assertEqual(
            domain_from_distinguished_name("CN=WS-01,OU=Workstations,DC=contoso,DC=local"),
            "contoso.local",
        )
        self.assertEqual(domain_from_distinguished_name("\x00"), "")

    def test_normalize_os_architecture(self):
        self.assertEqual(normalize_os_architecture("AMD64\x00"), "x64")
        self.assertEqual(normalize_os_architecture("x86_64"), "x64")
        self.assertEqual(normalize_os_architecture("ARM64"), "ARM64")
        self.assertEqual(normalize_os_architecture("aarch64"), "ARM64")
        self.assertEqual(normalize_os_architecture("x86"), "x86")
        self.assertEqual(normalize_os_architecture("i386"), "x86")
        self.assertEqual(normalize_os_architecture("IA64"), "IA64")
        self.assertEqual(
            normalize_os_architecture("20348.6016.amd64fre.fe_release_svc_prod1.261204-1954\x00"),
            "x64",
        )
        self.assertEqual(normalize_os_architecture("22621.1.arm64fre.ni_release"), "ARM64")
        self.assertEqual(normalize_os_architecture(""), "")


class WindowsSystemInfoParserTests(SimpleTestCase):
    def test_workgroup_host_with_null_domain_is_not_domain_joined(self):
        system_root = _FakeKey(
            "root",
            subkeys={
                "ControlSet001": _FakeKey(
                    "ControlSet001",
                    subkeys={
                        "Services": _FakeKey(
                            "Services",
                            subkeys={
                                "Tcpip": _FakeKey(
                                    "Tcpip",
                                    subkeys={
                                        "Parameters": _FakeKey(
                                            "Parameters",
                                            values={
                                                "Domain": "\x00",
                                                "DhcpDomain": "ec2.internal\x00",
                                            },
                                        )
                                    },
                                )
                            },
                        ),
                        "Control": _FakeKey(
                            "Control",
                            subkeys={
                                "Session Manager": _FakeKey(
                                    "Session Manager",
                                    subkeys={
                                        "Environment": _FakeKey(
                                            "Environment",
                                            values={"PROCESSOR_ARCHITECTURE": "AMD64\x00"},
                                        )
                                    },
                                )
                            },
                        ),
                    },
                )
            },
        )
        software_root = _FakeKey(
            "root",
            subkeys={
                "Microsoft": _FakeKey(
                    "Microsoft",
                    subkeys={
                        "Windows": _FakeKey(
                            "Windows",
                            subkeys={
                                "CurrentVersion": _FakeKey(
                                    "CurrentVersion",
                                    subkeys={
                                        "Group Policy": _FakeKey(
                                            "Group Policy",
                                            subkeys={
                                                "State": _FakeKey(
                                                    "State",
                                                    subkeys={
                                                        "Machine": _FakeKey(
                                                            "Machine",
                                                            values={"Distinguished-Name": "\x00"},
                                                        )
                                                    },
                                                )
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        security_root = _FakeKey(
            "root",
            subkeys={
                "Policy": _FakeKey(
                    "Policy",
                    subkeys={
                        "PolPrDmN": _FakeKey(
                            "PolPrDmN", values={"": _make_lsa_unicode("WORKGROUP")}
                        ),
                        "PolPrDmS": _FakeKey("PolPrDmS", values={"": b""}),
                    },
                )
            },
        )

        parser = _make_parser(system_root, software_root, security_root)
        domain_info = parser.parse_domain(hostname="WS-01")
        self.assertFalse(domain_info["is_domain_joined"])
        self.assertEqual(domain_info["domain"], "")
        self.assertEqual(domain_info["workgroup"], "WORKGROUP")
        self.assertEqual(domain_info["dhcp_domain"], "ec2.internal")

        arch = parser.parse_architecture()
        self.assertEqual(arch["os_arch"], "x64")
        self.assertEqual(arch["raw"], "AMD64")

    def test_ad_domain_joined_host_extracts_dns_netbios_and_dc(self):
        system_root = _FakeKey(
            "root",
            subkeys={
                "ControlSet001": _FakeKey(
                    "ControlSet001",
                    subkeys={
                        "Services": _FakeKey(
                            "Services",
                            subkeys={
                                "Tcpip": _FakeKey(
                                    "Tcpip",
                                    subkeys={
                                        "Parameters": _FakeKey(
                                            "Parameters",
                                            values={
                                                "Domain": "contoso.local\x00",
                                                "NV Domain": "contoso.local\x00",
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        software_root = _FakeKey(
            "root",
            subkeys={
                "Microsoft": _FakeKey(
                    "Microsoft",
                    subkeys={
                        "Windows": _FakeKey(
                            "Windows",
                            subkeys={
                                "CurrentVersion": _FakeKey(
                                    "CurrentVersion",
                                    subkeys={
                                        "Group Policy": _FakeKey(
                                            "Group Policy",
                                            subkeys={
                                                "History": _FakeKey(
                                                    "History",
                                                    values={"DCName": r"\\dc01.contoso.local"},
                                                )
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        security_root = _FakeKey(
            "root",
            subkeys={
                "Policy": _FakeKey(
                    "Policy",
                    subkeys={
                        "PolPrDmN": _FakeKey("PolPrDmN", values={"": _make_lsa_unicode("CONTOSO")}),
                        "PolPrDmS": _FakeKey(
                            "PolPrDmS", values={"": b"\x01\x04\x00\x00" + b"\x00" * 20}
                        ),
                    },
                )
            },
        )

        parser = _make_parser(system_root, software_root, security_root)
        domain_info = parser.parse_domain(hostname="WS-01")
        self.assertTrue(domain_info["is_domain_joined"])
        self.assertEqual(domain_info["domain"], "contoso.local")
        self.assertEqual(domain_info["dns_domain"], "contoso.local")
        self.assertEqual(domain_info["netbios_domain"], "CONTOSO")
        self.assertEqual(domain_info["domain_controller"], "dc01.contoso.local")

    def test_missing_security_hive_falls_back_to_distinguished_name(self):
        software_root = _FakeKey(
            "root",
            subkeys={
                "Microsoft": _FakeKey(
                    "Microsoft",
                    subkeys={
                        "Windows": _FakeKey(
                            "Windows",
                            subkeys={
                                "CurrentVersion": _FakeKey(
                                    "CurrentVersion",
                                    subkeys={
                                        "Group Policy": _FakeKey(
                                            "Group Policy",
                                            subkeys={
                                                "State": _FakeKey(
                                                    "State",
                                                    subkeys={
                                                        "Machine": _FakeKey(
                                                            "Machine",
                                                            values={
                                                                "Distinguished-Name": "CN=WS-02,DC=fabrikam,DC=com"
                                                            },
                                                        )
                                                    },
                                                )
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )

        parser = _make_parser(software_root=software_root)
        domain_info = parser.parse_domain(hostname="WS-02")
        self.assertTrue(domain_info["is_domain_joined"])
        self.assertEqual(domain_info["domain"], "fabrikam.com")
        self.assertEqual(domain_info["dns_domain"], "fabrikam.com")


class BackfillSystemInfoFromEsTests(TestCase):
    def test_backfills_workgroup_and_arch_preserving_metadata(self):
        org = Organization.objects.create(name="Contoso", folder_path="Contoso")
        system = System.objects.create(
            organization=org,
            name="WS-01",
            folder_path="WS-01",
            os="Windows",
            domain="",
            domain_info={"is_domain_joined": True},
            system_metadata={"extraction_method": "windows_registry", "custom": "keep"},
        )
        es = MagicMock()
        es.search.return_value = {
            "hits": {
                "hits": [
                    {
                        "_source": {
                            "hive_type": "SYSTEM",
                            "key_path": r"ControlSet001\Control\Session Manager\Environment",
                            "value_name": "PROCESSOR_ARCHITECTURE",
                            "data": "AMD64\x00",
                        }
                    },
                    {
                        "_source": {
                            "hive_type": "SYSTEM",
                            "key_path": r"ControlSet001\Services\Tcpip\Parameters",
                            "value_name": "Domain",
                            "data": "\x00",
                        }
                    },
                    {
                        "_source": {
                            "hive_type": "SYSTEM",
                            "key_path": r"ControlSet001\Services\Tcpip\Parameters",
                            "value_name": "DhcpDomain",
                            "data": "ec2.internal\x00",
                        }
                    },
                    {
                        "_source": {
                            "hive_type": "SECURITY",
                            "key_path": r"Policy\PolPrDmN",
                            "value_name": "",
                            "data": _to_hexdump(_make_lsa_unicode("WORKGROUP")),
                        }
                    },
                    {
                        "_source": {
                            "hive_type": "SECURITY",
                            "key_path": r"Policy\PolPrDmS",
                            "value_name": "",
                            "data": "",
                        }
                    },
                ]
            }
        }

        result = backfill_system_info_from_es(system, es)
        system.refresh_from_db()
        self.assertTrue(result["updated"])
        self.assertEqual(system.domain, "")
        self.assertFalse(system.domain_info["is_domain_joined"])
        self.assertEqual(system.domain_info["workgroup"], "WORKGROUP")
        self.assertEqual(system.domain_info["dhcp_domain"], "ec2.internal")
        self.assertEqual(system.system_metadata["os_arch"], "x64")
        self.assertEqual(system.system_metadata["processor_architecture"], "AMD64")
        self.assertEqual(system.system_metadata["custom"], "keep")

    def test_backfills_hostname_history_and_preserves_existing_6011(self):
        org = Organization.objects.create(name="Contoso", folder_path="Contoso")
        system = System.objects.create(
            organization=org,
            name="WS-01",
            folder_path="WS-01",
            hostname="WS-01",
            os="Windows",
            hostname_history=[
                {
                    "hostname": "WS-INIT",
                    "date": "2024-03-01T08:00:00Z",
                    "source": "evtx_6011",
                    "event_type": "renamed_from",
                }
            ],
        )

        def _fake_search(*, index, body, **_kwargs):
            if index == "registry*":
                return {
                    "hits": {
                        "hits": [
                            {
                                "_source": {
                                    "@timestamp": "2025-02-14T18:03:05Z",
                                    "hive_type": "SYSTEM",
                                    "key_path": r"ControlSet001\Control\ComputerName\ComputerName",
                                    "value_name": "ComputerName",
                                    "data": "WS-01\x00",
                                }
                            },
                            {
                                "_source": {
                                    "@timestamp": "2024-02-10T10:00:00Z",
                                    "hive_type": "SOFTWARE",
                                    "key_path": r"Microsoft\Windows NT\CurrentVersion",
                                    "value_name": "InstallDate",
                                    "data": 1707559200,
                                }
                            },
                        ]
                    }
                }
            if index == "evtx*" and "aggs" in body:
                return {
                    "aggregations": {
                        "by_hostname": {
                            "buckets": [
                                {
                                    "key": "WS-01",
                                    "first_seen": {"value_as_string": "2025-02-15T00:00:00Z"},
                                    "last_seen": {"value_as_string": "2025-04-01T12:00:00Z"},
                                }
                            ]
                        }
                    }
                }
            return {"hits": {"hits": []}}

        es = MagicMock()
        es.search.side_effect = _fake_search

        result = backfill_system_info_from_es(system, es)
        system.refresh_from_db()
        self.assertTrue(result["updated"])
        self.assertEqual(result["hostname_history_count"], 3)
        self.assertEqual(system.system_metadata["os_install_date"], "2024-02-10T10:00:00Z")
        by_src = {e["source"]: e for e in system.hostname_history}
        self.assertIn("evtx_6011", by_src)
        self.assertEqual(by_src["registry_computer_name"]["date"], "2025-02-14T18:03:05Z")
        self.assertEqual(by_src["evtx_observed"]["last_seen"], "2025-04-01T12:00:00Z")


class HostnameHistoryRegistryTests(SimpleTestCase):
    def test_raw_yarp_key_uses_last_written_timestamp(self):
        cn_ts = datetime(2024, 8, 15, 12, 30, 0, tzinfo=timezone.utc)
        system_root = _FakeKey(
            "ROOT",
            subkeys={
                "ControlSet001": _FakeKey(
                    "ControlSet001",
                    subkeys={
                        "Control": _FakeKey(
                            "Control",
                            subkeys={
                                "ComputerName": _FakeKey(
                                    "ComputerName",
                                    subkeys={
                                        "ComputerName": _FakeYarpKey(
                                            "ComputerName",
                                            values={"ComputerName": "WS-YARP"},
                                            timestamp=cn_ts,
                                        ),
                                    },
                                )
                            },
                        )
                    },
                ),
            },
        )
        parser = _make_parser(system_root=system_root)
        name, ts = parser._get_computer_name_entry_from_path(
            r"ControlSet001\Control\ComputerName\ComputerName"
        )
        self.assertEqual(name, "WS-YARP")
        self.assertEqual(ts, "2024-08-15T12:30:00Z")

    def test_uses_computer_name_key_timestamp_and_ignores_active_timestamp(self):
        cn_ts = datetime(2024, 11, 5, 14, 22, 0, tzinfo=timezone.utc)
        active_ts = datetime(2025, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
        cs2_ts = datetime(2024, 5, 1, 8, 0, 0, tzinfo=timezone.utc)
        system_root = _FakeKey(
            "ROOT",
            subkeys={
                "ControlSet001": _FakeKey(
                    "ControlSet001",
                    subkeys={
                        "Control": _FakeKey(
                            "Control",
                            subkeys={
                                "ComputerName": _FakeKey(
                                    "ComputerName",
                                    subkeys={
                                        "ComputerName": _FakeKey(
                                            "ComputerName",
                                            values={"ComputerName": "WS-01\x00"},
                                            timestamp=cn_ts,
                                        ),
                                        "ActiveComputerName": _FakeKey(
                                            "ActiveComputerName",
                                            values={"ComputerName": "WS-OLD"},
                                            timestamp=active_ts,
                                        ),
                                    },
                                )
                            },
                        )
                    },
                ),
                "ControlSet002": _FakeKey(
                    "ControlSet002",
                    subkeys={
                        "Control": _FakeKey(
                            "Control",
                            subkeys={
                                "ComputerName": _FakeKey(
                                    "ComputerName",
                                    subkeys={
                                        "ComputerName": _FakeKey(
                                            "ComputerName",
                                            values={"ComputerName": "WS-LKG"},
                                            timestamp=cs2_ts,
                                        )
                                    },
                                )
                            },
                        )
                    },
                ),
            },
        )
        parser = _make_parser(system_root=system_root)
        history = parser.parse_hostname_history(current_hostname="WS-01")
        by_source = {e["source"]: e for e in history}
        self.assertEqual(by_source["registry_computer_name"]["hostname"], "WS-01")
        self.assertEqual(by_source["registry_computer_name"]["date"], "2024-11-05T14:22:00Z")
        self.assertEqual(by_source["registry_active_vs_current"]["hostname"], "WS-OLD")
        self.assertEqual(by_source["registry_active_vs_current"]["date"], "Unknown")
        self.assertEqual(by_source["registry_controlset002"]["hostname"], "WS-LKG")
        self.assertEqual(by_source["registry_controlset002"]["date"], "2024-05-01T08:00:00Z")

    def test_falls_back_to_os_install_date_when_key_timestamp_missing(self):
        system_root = _FakeKey(
            "ROOT",
            subkeys={
                "ControlSet001": _FakeKey(
                    "ControlSet001",
                    subkeys={
                        "Control": _FakeKey(
                            "Control",
                            subkeys={
                                "ComputerName": _FakeKey(
                                    "ComputerName",
                                    subkeys={
                                        "ComputerName": _FakeKey(
                                            "ComputerName",
                                            values={"ComputerName": "SRV-APP-01"},
                                            timestamp=None,
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        )
        install_filetime = (1707559200 + 11644473600) * 10_000_000
        software_root = _FakeKey(
            "ROOT",
            subkeys={
                "Microsoft": _FakeKey(
                    "Microsoft",
                    subkeys={
                        "Windows NT": _FakeKey(
                            "Windows NT",
                            subkeys={
                                "CurrentVersion": _FakeKey(
                                    "CurrentVersion",
                                    values={"InstallTime": install_filetime},
                                )
                            },
                        )
                    },
                )
            },
        )
        parser = _make_parser(system_root=system_root, software_root=software_root)
        install_date = parser.parse_os_install_date()
        self.assertEqual(install_date, "2024-02-10T10:00:00Z")
        history = parser.parse_hostname_history(
            current_hostname="SRV-APP-01", os_install_date=install_date
        )
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["source"], "registry_install_date")
        self.assertEqual(history[0]["date"], "2024-02-10T10:00:00Z")
