"""Unit tests for registry identity extractors (mocked key trees / records)."""

from __future__ import annotations

import unittest

from processor.parsers.registry.identity_extractors import (
    DOC_PROFILELIST,
    DOC_SAM_GROUP,
    DOC_SAM_USER,
    DOC_TSC_DESTINATION,
    SOURCE_PROFILELIST,
    SOURCE_SAM,
    SOURCE_TSC,
    extract_identity_docs,
    extract_identity_docs_from_tree,
    username_from_profile_image_path,
)


class ProfileListExtractorTest(unittest.TestCase):
    def test_profilelist_sid_to_path_from_tree(self) -> None:
        sid = "S-1-5-21-1000-2000-3000-1001"
        tree = {
            "Microsoft": {
                "Windows NT": {
                    "CurrentVersion": {
                        "ProfileList": {
                            sid: {
                                "_values": {
                                    "ProfileImagePath": r"C:\Users\bob",
                                },
                                "_timestamp": "2024-06-01T12:00:00",
                            }
                        }
                    }
                }
            }
        }
        docs = extract_identity_docs_from_tree(
            tree,
            hive_type="SOFTWARE",
            case_name="case-a",
            system_name="host-a",
        )
        self.assertEqual(len(docs), 1)
        doc = docs[0]
        self.assertEqual(doc["identity_doc_type"], DOC_PROFILELIST)
        self.assertEqual(doc["sid"], sid)
        self.assertEqual(doc["profile_image_path"], r"C:\Users\bob")
        self.assertEqual(doc["username"], "bob")
        self.assertEqual(doc["source"], SOURCE_PROFILELIST)
        self.assertEqual(doc["case_name"], "case-a")
        self.assertEqual(doc["system_name"], "host-a")
        self.assertIn(SOURCE_PROFILELIST, doc["tags"])

    def test_username_from_profile_image_path(self) -> None:
        self.assertEqual(
            username_from_profile_image_path(r"C:\Users\alice"),
            "alice",
        )
        self.assertIsNone(username_from_profile_image_path(r"C:\Windows\ServiceProfiles"))


class SamGroupExtractorTest(unittest.TestCase):
    def test_sam_group_membership_from_tree(self) -> None:
        member_sid = "S-1-5-21-1-2-3-1001"
        tree = {
            "SAM": {
                "Domains": {
                    "Account": {
                        "Users": {
                            "Names": {
                                "bob": {
                                    "_values": {"rid": 1001, "sid": member_sid},
                                }
                            }
                        }
                    },
                    "Builtin": {
                        "Aliases": {
                            "00000220": {
                                "_values": {
                                    "group_name": "Administrators",
                                    "member_sids": [member_sid],
                                    "member_names": ["bob"],
                                }
                            }
                        }
                    },
                }
            }
        }
        docs = extract_identity_docs(
            hive_type="SAM",
            case_name="case-b",
            system_name="host-b",
            key_tree=tree,
        )
        users = [d for d in docs if d["identity_doc_type"] == DOC_SAM_USER]
        groups = [d for d in docs if d["identity_doc_type"] == DOC_SAM_GROUP]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["username"], "bob")
        self.assertEqual(users[0]["sid"], member_sid)
        self.assertEqual(users[0]["source"], SOURCE_SAM)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0]["group_name"], "Administrators")
        self.assertEqual(groups[0]["member_sids"], [member_sid])
        self.assertEqual(groups[0]["member_names"], ["bob"])


class TscUsernameHintTest(unittest.TestCase):
    def test_tsc_username_hint_from_tree(self) -> None:
        tree = {
            "Software": {
                "Microsoft": {
                    "Terminal Server Client": {
                        "Default": {
                            "_values": {"MRU0": "dc01.contoso.com"},
                            "_timestamp": "2024-07-01T08:00:00",
                        },
                        "Servers": {
                            "dc01.contoso.com": {
                                "_values": {
                                    "UsernameHint": r"CONTOSO\alice",
                                    "CertHash": "aabbccddeeff",
                                },
                                "_last_write": "2024-07-02T09:30:00",
                            }
                        },
                    }
                }
            }
        }
        docs = extract_identity_docs_from_tree(
            tree,
            hive_type="NTUSER",
            case_name="case-c",
            system_name="ws-01",
            source_path=r"C/Users/alice/NTUSER.DAT",
        )
        tsc_docs = [d for d in docs if d["identity_doc_type"] == DOC_TSC_DESTINATION]
        self.assertEqual(len(tsc_docs), 1)
        doc = tsc_docs[0]
        self.assertEqual(doc["host"], "dc01.contoso.com")
        self.assertEqual(doc["username_hint"], r"CONTOSO\alice")
        self.assertEqual(doc["cert_hash"], "aabbccddeeff")
        self.assertEqual(doc["mru_index"], 0)
        self.assertEqual(doc["source"], SOURCE_TSC)
        self.assertEqual(doc["system_name"], "ws-01")
        self.assertEqual(doc["last_write"], "2024-07-02T09:30:00")

        profile_docs = [d for d in docs if d["identity_doc_type"] == "ntuser_profile"]
        self.assertEqual(len(profile_docs), 1)
        self.assertEqual(profile_docs[0]["username"], "alice")
        self.assertEqual(profile_docs[0]["profile_image_path"], r"C:\Users\alice")


class HostRdpPolicyTest(unittest.TestCase):
    def test_system_rdp_policy_from_tree(self) -> None:
        tree = {
            "ControlSet001": {
                "Control": {
                    "Terminal Server": {
                        "_values": {"fDenyTSConnections": 0},
                        "WinStations": {
                            "RDP-Tcp": {
                                "_values": {"PortNumber": 3389},
                            }
                        },
                    }
                }
            }
        }
        docs = extract_identity_docs_from_tree(
            tree,
            hive_type="SYSTEM",
            case_name="case-d",
            system_name="host-d",
        )
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["identity_doc_type"], "host_rdp_policy")
        self.assertEqual(docs[0]["f_deny_ts_connections"], 0)
        self.assertEqual(docs[0]["rdp_port"], 3389)


if __name__ == "__main__":
    unittest.main()
