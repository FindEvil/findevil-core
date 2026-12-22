"""Minimal raw EVTX JSON fixtures for Tier 1 golden tests."""

from __future__ import annotations

from typing import Any, Dict


def _base_system(channel: str, event_id: int, *, record_id: int = 1) -> Dict[str, Any]:
    return {
        "Channel": channel,
        "Computer": "HOST01.example.local",
        "EventID": event_id,
        "EventRecordID": record_id,
        "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
        "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
    }


def raw_4624_network() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4624, record_id=100),
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
                "TargetUserSid": "S-1-5-21-111-222-333-1001",
                "TargetLogonId": "0x1a2b3c",
                "TargetLinkedLogonId": "0x0",
                "LogonType": 3,
                "IpAddress": "192.168.1.10",
            },
        }
    }


def raw_4624_rdp() -> Dict[str, Any]:
    raw = raw_4624_network()
    raw["Event"]["EventData"]["LogonType"] = 10
    raw["Event"]["EventData"]["IpAddress"] = "10.0.0.5"
    return raw


def raw_4625() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4625, record_id=101),
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
                "LogonType": 3,
                "Status": "0xc000006d",
            },
        }
    }


def raw_4634() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4634, record_id=102),
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
            },
        }
    }


def raw_4647() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4647, record_id=1021),
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
            },
        }
    }


def raw_4648() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4648, record_id=103),
            "EventData": {
                "SubjectUserName": "admin",
                "SubjectDomainName": "EXAMPLE",
                "TargetUserName": "svc",
                "TargetDomainName": "EXAMPLE",
            },
        }
    }


def raw_4697() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4697, record_id=104),
            "EventData": {
                "SubjectUserName": "admin",
                "SubjectDomainName": "EXAMPLE",
                "ServiceName": "BadSvc",
                "ServiceFileName": "C:\\temp\\evil.exe",
            },
        }
    }


def raw_7045() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                **_base_system("System", 7045, record_id=105),
                "Provider": {"#attributes": {"Name": "Service Control Manager"}},
            },
            "EventData": {
                "ServiceName": "BadSvc",
                "ImagePath": "C:\\temp\\evil.exe",
                "AccountName": "LocalSystem",
            },
        }
    }


def raw_104() -> Dict[str, Any]:
    """System 104 — non-Security log cleared (here: PowerShell Operational)."""
    return {
        "Event": {
            "System": {
                **_base_system("System", 104, record_id=106),
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Eventlog"}},
            },
            "UserData": {
                "LogFileCleared": {
                    "SubjectUserSid": "S-1-5-21-111-222-333-1001",
                    "SubjectUserName": "admin",
                    "SubjectDomainName": "EXAMPLE",
                    "SubjectLogonId": "0x1a2b3c",
                    "Channel": "Microsoft-Windows-PowerShell/Operational",
                }
            },
        }
    }


def raw_104_application() -> Dict[str, Any]:
    """System 104 clearing the Application log."""
    raw = raw_104()
    raw["Event"]["UserData"]["LogFileCleared"]["Channel"] = "Application"
    raw["Event"]["System"]["EventRecordID"] = 108
    return raw


def raw_1102() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 1102, record_id=107),
            "UserData": {
                "LogFileCleared": {
                    "SubjectUserSid": "S-1-5-21-111-222-333-1001",
                    "SubjectUserName": "admin",
                    "SubjectDomainName": "EXAMPLE",
                    "SubjectLogonId": "0x1a2b3c",
                }
            },
        }
    }


def raw_1100() -> Dict[str, Any]:
    """Security 1100 — Event Log service shut down (no Subject SID)."""
    return {
        "Event": {
            "System": _base_system("Security", 1100, record_id=109),
            "UserData": {"ServiceShutdown": {}},
        }
    }


def raw_ts_21() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                **_base_system(
                    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                    21,
                    record_id=108,
                ),
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-TerminalServices-LocalSessionManager"}},
            },
            "EventData": {"User": "jdoe", "Source Network Address": "10.0.0.5"},
        }
    }


def raw_ts_24() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                **_base_system(
                    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                    24,
                    record_id=109,
                ),
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-TerminalServices-LocalSessionManager"}},
            },
            "EventData": {"User": "jdoe"},
        }
    }


def raw_ts_40() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                **_base_system(
                    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
                    40,
                    record_id=110,
                ),
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-TerminalServices-LocalSessionManager"}},
            },
            "EventData": {"User": "jdoe", "Reason": 12},
        }
    }


def raw_1149_rcm() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                **_base_system(
                    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
                    1149,
                    record_id=111,
                ),
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-TerminalServices-RemoteConnectionManager"}},
            },
            "UserData": {
                "EventXML": {
                    "Param1": "jdoe",
                    "Param2": "EXAMPLE",
                    "Param3": "203.0.113.10",
                }
            },
        }
    }


def raw_generic_1008() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Application",
                "Computer": "HOST01",
                "EventID": 1000,
                "EventRecordID": 112,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-06-01T00:00:00.000Z"}},
            },
            "EventData": {"Data": "app error"},
        }
    }

def raw_missing_time() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Application",
                "Computer": "HOST01",
                "EventID": 1001,
                "EventRecordID": 113,
            },
            "EventData": {},
        }
    }


def raw_invalid_time() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Application",
                "Computer": "HOST01",
                "EventID": 1002,
                "EventRecordID": 114,
                "TimeCreated": {"#attributes": {"SystemTime": "not-a-valid-timestamp"}},
            },
            "EventData": {},
        }
    }


def raw_powershell_4104_userid() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-PowerShell/Operational",
                "Computer": "HOST01",
                "EventID": 4104,
                "EventRecordID": 200,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "ScriptBlockId": "11111111-2222-3333-4444-555555555555",
                "ScriptBlockText": "Get-Process",
                "UserId": "EXAMPLE\\jdoe",
            },
        }
    }


def raw_powershell_4103_context() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-PowerShell/Operational",
                "Computer": "HOST01",
                "EventID": 4103,
                "EventRecordID": 201,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "ContextInfo": "User = EXAMPLE\\admin\nHost Name = HOST01",
                "Payload": "CommandStarted",
            },
        }
    }


def raw_powershell_400_user_blob() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Windows PowerShell",
                "Computer": "HOST01",
                "EventID": 400,
                "EventRecordID": 202,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:12.899659Z"}},
            },
            "EventData": {
                "Data": (
                    "Engine state is changed from None to Available.\n\n"
                    "HostApplication=powershell.exe\n"
                    "User=EXAMPLE\\psuser\n"
                    "HostId=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                ),
            },
        }
    }


def raw_powershell_403() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Windows PowerShell",
                "Computer": "HOST01",
                "EventID": 403,
                "EventRecordID": 203,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:40:00.000000Z"}},
            },
            "EventData": {
                "Data": (
                    "Engine state is changed from Available to Stopped.\n\n"
                    "HostApplication=powershell.exe\n"
                    "User=EXAMPLE\\psuser\n"
                    "HostId=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                ),
            },
        }
    }


def raw_powershell_600() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Windows PowerShell",
                "Computer": "HOST01",
                "EventID": 600,
                "EventRecordID": 204,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:36:15.000000Z"}},
            },
            "EventData": {
                "Data": (
                    "ProviderName=Registry\n"
                    "NewProviderState=Started\n"
                    "HostId=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n"
                    "RunspaceId=ffffffff-1111-2222-3333-444444444444"
                ),
            },
        }
    }


def raw_defender_1116() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-Windows Defender/Operational",
                "Computer": "HOST01",
                "EventID": 1116,
                "EventRecordID": 300,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:45:00.000000Z"}},
            },
            "EventData": {
                "Threat Name": "Trojan:Win32/Example.A",
                "Path": "C:\\Users\\jdoe\\malware.exe",
                "Category Name": "Trojan",
                "Detection User": "EXAMPLE\\jdoe",
            },
        }
    }


def raw_defender_1117() -> Dict[str, Any]:
    return {
        "Event": {
            "System": {
                "Channel": "Microsoft-Windows-Windows Defender/Operational",
                "Computer": "HOST01",
                "EventID": 1117,
                "EventRecordID": 301,
                "TimeCreated": {"#attributes": {"SystemTime": "2024-11-08T16:46:00.000000Z"}},
            },
            "EventData": {
                "Threat Name": "Trojan:Win32/Example.A",
                "Path": "C:\\Users\\jdoe\\malware.exe",
                "Action Name": "Quarantine",
                "Detection User": "EXAMPLE\\jdoe",
            },
        }
    }


def raw_4627() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4627, record_id=201),
            "EventData": {
                "TargetUserName": "jdoe",
                "TargetDomainName": "EXAMPLE",
                "TargetUserSid": "S-1-5-21-111-222-333-1001",
                "TargetLogonId": "0x1a2b3c",
                "GroupMembership": "S-1-5-21-111-222-333-512\nS-1-5-32-544\nDomain Admins",
            },
        }
    }


def raw_4672() -> Dict[str, Any]:
    return {
        "Event": {
            "System": _base_system("Security", 4672, record_id=202),
            "EventData": {
                "SubjectUserName": "jdoe",
                "SubjectDomainName": "EXAMPLE",
                "SubjectUserSid": "S-1-5-21-111-222-333-1001",
                "SubjectLogonId": "0x1a2b3c",
                "PrivilegeList": "SeDebugPrivilege\nSeBackupPrivilege",
            },
        }
    }
