#!/usr/bin/env python3
"""Structured identity enrichment from registry hives (ProfileList, SAM, TSC, RDP).

Emits documents into the ``registry`` index with discriminant ``identity_doc_type``.
Extraction prefers an open YARP hive (``find_key``), then mocked key trees, then
already-walked key/value records from ``RegistryParser.gretl``.
"""

from __future__ import annotations

import logging
import re
import struct
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger(__name__)

IDENTITY_HIVE_TYPES = frozenset({"SOFTWARE", "SAM", "NTUSER", "SYSTEM"})

SOURCE_PROFILELIST = "registry_profilelist"
SOURCE_SAM = "registry_sam"
SOURCE_TSC = "registry_tsc"
SOURCE_NTUSER = "registry_ntuser"
SOURCE_HOST_RDP = "registry_host_rdp"

DOC_PROFILELIST = "profilelist"
DOC_SAM_USER = "sam_user"
DOC_SAM_GROUP = "sam_group"
DOC_TSC_DESTINATION = "tsc_destination"
DOC_NTUSER_PROFILE = "ntuser_profile"
DOC_HOST_RDP_POLICY = "host_rdp_policy"

_SID_RE = re.compile(r"^S-1-\d+(?:-\d+)+$", re.IGNORECASE)
_PROFILE_USERS_RE = re.compile(r"(?i)(?:^|[\\/])Users[\\/]([^\\/]+)[\\/]?$")
_NTUSER_PATH_RE = re.compile(r"(?i)(?:^|[\\/])Users[\\/]([^\\/]+)[\\/]NTUSER\.DAT$")

# Walked-record path matchers (tolerant of root / hive prefixes).
_PROFILELIST_VALUE_RE = re.compile(
    r"(?i)(?:^|\\)Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\"
    r"(S-1-\d+(?:-\d+)+)$"
)
_SAM_NAMES_RE = re.compile(r"(?i)(?:^|\\)SAM\\Domains\\Account\\Users\\Names\\([^\\]+)$")
_SAM_USER_RID_RE = re.compile(r"(?i)(?:^|\\)SAM\\Domains\\Account\\Users\\([0-9A-Fa-f]{8})$")
_SAM_ALIAS_RE = re.compile(r"(?i)(?:^|\\)SAM\\Domains\\(?:Account|Builtin)\\Aliases\\([^\\]+)$")
_TSC_DEFAULT_RE = re.compile(r"(?i)(?:^|\\)Software\\Microsoft\\Terminal Server Client\\Default$")
_TSC_SERVER_RE = re.compile(
    r"(?i)(?:^|\\)Software\\Microsoft\\Terminal Server Client\\Servers\\([^\\]+)$"
)
_TS_CONTROL_RE = re.compile(
    r"(?i)(?:^|\\)(?:ControlSet\d+|CurrentControlSet)\\Control\\Terminal Server$"
)
_RDP_TCP_RE = re.compile(
    r"(?i)(?:^|\\)(?:ControlSet\d+|CurrentControlSet)\\Control\\Terminal Server\\"
    r"WinStations\\RDP-Tcp$"
)
_TS_POLICY_RE = re.compile(r"(?i)(?:^|\\)Policies\\Microsoft\\Windows NT\\Terminal Services$")


def sanitize_reg_str(value: Any) -> str:
    """Strip embedded nulls and whitespace from registry string values."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-16-le", errors="ignore")
        except Exception:
            value = value.decode("utf-8", errors="ignore")
    if not isinstance(value, str):
        value = str(value)
    return value.replace("\x00", "").strip()


def username_from_profile_image_path(path: str) -> Optional[str]:
    """Derive username from ``C:\\Users\\<name>``-style ProfileImagePath."""
    cleaned = sanitize_reg_str(path).replace("/", "\\").rstrip("\\")
    match = _PROFILE_USERS_RE.search(cleaned)
    if match:
        return match.group(1)
    return None


def username_from_ntuser_source_path(source_path: str) -> Optional[str]:
    """Derive profile username from an evidence path ending in Users\\name\\NTUSER.DAT."""
    cleaned = (source_path or "").replace("/", "\\")
    match = _NTUSER_PATH_RE.search(cleaned)
    if match:
        return match.group(1)
    return None


def _base_doc(
    *,
    identity_doc_type: str,
    source: str,
    case_name: str,
    system_name: str,
    hive_type: str,
    timestamp: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    doc: Dict[str, Any] = {
        "type": "identity_enrichment",
        "identity_doc_type": identity_doc_type,
        "source": source,
        "tags": [source],
        "case_name": case_name,
        "system_name": system_name,
        "hive_type": hive_type,
    }
    if timestamp:
        doc["@timestamp"] = timestamp
    if extra:
        doc.update(extra)
    return doc


def _tree_child(node: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    if not isinstance(node, dict):
        return None
    target = name.lower()
    for key, value in node.items():
        if key.startswith("_"):
            continue
        if isinstance(value, dict) and key.lower() == target:
            return value
    return None


def _tree_navigate(root: Dict[str, Any], parts: Iterable[str]) -> Optional[Dict[str, Any]]:
    node: Optional[Dict[str, Any]] = root
    for part in parts:
        if node is None:
            return None
        node = _tree_child(node, part)
    return node


def _tree_values(node: Dict[str, Any]) -> Dict[str, Any]:
    values = node.get("_values")
    return values if isinstance(values, dict) else {}


def _tree_timestamp(node: Dict[str, Any]) -> Optional[str]:
    raw = node.get("_last_write") or node.get("_timestamp")
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw.isoformat()
    return str(raw)


def _tree_subkeys(node: Dict[str, Any]) -> Iterable[Tuple[str, Dict[str, Any]]]:
    for key, value in node.items():
        if key.startswith("_"):
            continue
        if isinstance(value, dict):
            yield key, value


def _yarp_timestamp(key) -> Optional[str]:
    try:
        return key.last_written_timestamp().isoformat()
    except Exception:
        return None


def _yarp_value_data(key, name: str) -> Any:
    try:
        value = key.value(name)
    except Exception:
        return None
    if value is None:
        return None
    try:
        return value.data()
    except Exception:
        return None


def _parse_sid_bytes(data: bytes, offset: int = 0) -> Optional[Tuple[str, int]]:
    """Parse a Windows SID at offset; return (sid_string, bytes_consumed)."""
    if offset + 8 > len(data):
        return None
    revision = data[offset]
    sub_auth_count = data[offset + 1]
    if revision != 1 or sub_auth_count > 15:
        return None
    needed = 8 + 4 * sub_auth_count
    if offset + needed > len(data):
        return None
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    parts = [f"S-1-{authority}"]
    for i in range(sub_auth_count):
        start = offset + 8 + 4 * i
        parts.append(str(struct.unpack_from("<I", data, start)[0]))
    return "-".join(parts), needed


def _sids_from_binary_blob(data: Any) -> List[str]:
    """Best-effort extract of SIDs from SAM C / Members binary blobs."""
    if isinstance(data, str):
        # Already decoded list or comma-separated SIDs (mocked records).
        parts = [p.strip() for p in data.split(",") if p.strip()]
        return [p for p in parts if _SID_RE.match(p)]
    if not isinstance(data, (bytes, bytearray)):
        return []
    blob = bytes(data)
    sids: List[str] = []
    i = 0
    while i < len(blob) - 8:
        parsed = _parse_sid_bytes(blob, i)
        if parsed:
            sid, consumed = parsed
            if sid not in sids:
                sids.append(sid)
            i += consumed
        else:
            i += 1
    return sids


def _rid_from_hex_key(name: str) -> Optional[int]:
    try:
        return int(name, 16)
    except (TypeError, ValueError):
        return None


def _machine_sid_from_f_value(data: Any) -> Optional[str]:
    """Extract domain/machine SID prefix from SAM Account F value when possible."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 0x34:
        return None
    # Common layout: SID starts near offset 0x28 for Domain Account F.
    for offset in (0x28, 0x24, 0x30, 0x18):
        parsed = _parse_sid_bytes(bytes(data), offset)
        if parsed:
            sid, _ = parsed
            # Machine SID usually S-1-5-21-A-B-C (no RID).
            parts = sid.split("-")
            if len(parts) >= 5 and parts[1] == "1" and parts[2] == "5":
                return sid
    return None


def _compose_sid(machine_sid: Optional[str], rid: Optional[int]) -> Optional[str]:
    if not machine_sid or rid is None:
        return None
    base = machine_sid.rstrip("-")
    parts = base.split("-")
    if len(parts) >= 8:
        # Already includes RID — replace last component.
        return "-".join(parts[:-1] + [str(rid)])
    return f"{base}-{rid}"


# ---------------------------------------------------------------------------
# ProfileList
# ---------------------------------------------------------------------------


def extract_profilelist_from_tree(
    tree: Dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SOFTWARE",
) -> List[Dict[str, Any]]:
    """Extract ProfileList SID → path docs from a mocked SOFTWARE key tree."""
    profile_list = _tree_navigate(
        tree, ["Microsoft", "Windows NT", "CurrentVersion", "ProfileList"]
    )
    if not profile_list:
        return []
    docs: List[Dict[str, Any]] = []
    for sid, node in _tree_subkeys(profile_list):
        if not _SID_RE.match(sid):
            continue
        values = _tree_values(node)
        path = sanitize_reg_str(values.get("ProfileImagePath", ""))
        if not path:
            continue
        docs.append(
            _base_doc(
                identity_doc_type=DOC_PROFILELIST,
                source=SOURCE_PROFILELIST,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=_tree_timestamp(node),
                extra={
                    "sid": sid,
                    "profile_image_path": path,
                    "username": username_from_profile_image_path(path),
                    "key_path": (r"Microsoft\Windows NT\CurrentVersion\ProfileList\\" + sid),
                },
            )
        )
    return docs


def extract_profilelist_from_records(
    records: List[Dict[str, Any]],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SOFTWARE",
) -> List[Dict[str, Any]]:
    """Extract ProfileList docs from walked registry value records."""
    by_sid: Dict[str, Dict[str, Any]] = {}
    for record in records:
        if record.get("type") != "value":
            continue
        if sanitize_reg_str(record.get("value_name")) != "ProfileImagePath":
            continue
        key_path = sanitize_reg_str(record.get("key_path"))
        match = _PROFILELIST_VALUE_RE.search(key_path.replace("/", "\\"))
        if not match:
            continue
        sid = match.group(1)
        path = sanitize_reg_str(record.get("data"))
        if not path:
            continue
        by_sid[sid] = {
            "sid": sid,
            "profile_image_path": path,
            "username": username_from_profile_image_path(path),
            "key_path": key_path,
            "@timestamp": record.get("@timestamp"),
        }
    docs: List[Dict[str, Any]] = []
    for payload in by_sid.values():
        ts = payload.pop("@timestamp", None)
        docs.append(
            _base_doc(
                identity_doc_type=DOC_PROFILELIST,
                source=SOURCE_PROFILELIST,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=ts if isinstance(ts, str) else None,
                extra=payload,
            )
        )
    return docs


def extract_profilelist_from_hive(
    hive,
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SOFTWARE",
) -> List[Dict[str, Any]]:
    """Extract ProfileList using YARP ``find_key``."""
    try:
        key = hive.find_key(r"Microsoft\Windows NT\CurrentVersion\ProfileList")
    except Exception:
        key = None
    if key is None:
        return []
    docs: List[Dict[str, Any]] = []
    try:
        subkeys = list(key.subkeys())
    except Exception:
        return []
    for sk in subkeys:
        try:
            sid = sk.name()
        except Exception:
            continue
        if not sid or not _SID_RE.match(sid):
            continue
        path = sanitize_reg_str(_yarp_value_data(sk, "ProfileImagePath"))
        if not path:
            continue
        docs.append(
            _base_doc(
                identity_doc_type=DOC_PROFILELIST,
                source=SOURCE_PROFILELIST,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=_yarp_timestamp(sk),
                extra={
                    "sid": sid,
                    "profile_image_path": path,
                    "username": username_from_profile_image_path(path),
                    "key_path": sk.path() if hasattr(sk, "path") else sid,
                },
            )
        )
    return docs


# ---------------------------------------------------------------------------
# SAM users / groups
# ---------------------------------------------------------------------------


def extract_sam_from_tree(
    tree: Dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SAM",
) -> List[Dict[str, Any]]:
    """Extract ``sam_user`` / ``sam_group`` docs from a mocked SAM key tree."""
    docs: List[Dict[str, Any]] = []
    account = _tree_navigate(tree, ["SAM", "Domains", "Account"])
    if account is None:
        account = _tree_navigate(tree, ["Domains", "Account"])

    machine_sid = None
    rid_to_user: Dict[int, str] = {}
    users_node = _tree_child(account, "Users") if account else None
    if users_node:
        f_data = _tree_values(account or {}).get("F")
        machine_sid = (
            _machine_sid_from_f_value(f_data)
            or sanitize_reg_str(_tree_values(account or {}).get("machine_sid", ""))
            or None
        )
        if machine_sid and not _SID_RE.match(machine_sid):
            machine_sid = None

        names = _tree_child(users_node, "Names")
        if names:
            for username, node in _tree_subkeys(names):
                values = _tree_values(node)
                rid = values.get("rid")
                if rid is None:
                    # Default value data may carry RID in mocks.
                    rid = values.get("") or values.get("(default)")
                try:
                    rid_i = int(rid) if rid is not None else None
                except (TypeError, ValueError):
                    rid_i = None
                if rid_i is not None:
                    rid_to_user[rid_i] = username
                sid = sanitize_reg_str(values.get("sid", "")) or _compose_sid(machine_sid, rid_i)
                docs.append(
                    _base_doc(
                        identity_doc_type=DOC_SAM_USER,
                        source=SOURCE_SAM,
                        case_name=case_name,
                        system_name=system_name,
                        hive_type=hive_type,
                        timestamp=_tree_timestamp(node),
                        extra={
                            "sid": sid,
                            "username": username,
                            "rid": rid_i,
                            "key_path": rf"SAM\Domains\Account\Users\Names\{username}",
                        },
                    )
                )

        for rid_name, node in _tree_subkeys(users_node):
            if rid_name.lower() == "names":
                continue
            rid_i = _rid_from_hex_key(rid_name)
            if rid_i is None:
                continue
            if rid_i in rid_to_user:
                continue
            values = _tree_values(node)
            username = sanitize_reg_str(values.get("username", ""))
            if not username:
                continue
            rid_to_user[rid_i] = username
            sid = sanitize_reg_str(values.get("sid", "")) or _compose_sid(machine_sid, rid_i)
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_SAM_USER,
                    source=SOURCE_SAM,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=_tree_timestamp(node),
                    extra={
                        "sid": sid,
                        "username": username,
                        "rid": rid_i,
                        "key_path": rf"SAM\Domains\Account\Users\{rid_name}",
                    },
                )
            )

    for domain in ("Builtin", "Account"):
        aliases_parent = None
        if account and domain == "Account":
            aliases_parent = account
        else:
            aliases_parent = _tree_navigate(tree, ["SAM", "Domains", domain])
            if aliases_parent is None:
                aliases_parent = _tree_navigate(tree, ["Domains", domain])
        aliases = _tree_child(aliases_parent, "Aliases") if aliases_parent else None
        if not aliases:
            continue
        for alias_name, node in _tree_subkeys(aliases):
            values = _tree_values(node)
            group_name = sanitize_reg_str(
                values.get("group_name") or values.get("Name") or alias_name
            )
            member_sids = values.get("member_sids") or values.get("Members") or []
            if isinstance(member_sids, str):
                member_sids = _sids_from_binary_blob(member_sids)
            elif isinstance(member_sids, (bytes, bytearray)):
                member_sids = _sids_from_binary_blob(member_sids)
            else:
                member_sids = [sanitize_reg_str(s) for s in member_sids if s]
            member_names = values.get("member_names") or []
            if isinstance(member_names, str):
                member_names = [n.strip() for n in member_names.split(",") if n.strip()]
            else:
                member_names = [sanitize_reg_str(n) for n in member_names if n]
            if not member_names and rid_to_user:
                for msid in member_sids:
                    try:
                        rid = int(msid.split("-")[-1])
                    except ValueError:
                        continue
                    if rid in rid_to_user:
                        member_names.append(rid_to_user[rid])
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_SAM_GROUP,
                    source=SOURCE_SAM,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=_tree_timestamp(node),
                    extra={
                        "group_name": group_name,
                        "sid": sanitize_reg_str(values.get("sid", "")) or None,
                        "member_sids": member_sids,
                        "member_names": member_names,
                        "key_path": rf"SAM\Domains\{domain}\Aliases\{alias_name}",
                    },
                )
            )
    return docs


def extract_sam_from_records(
    records: List[Dict[str, Any]],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SAM",
) -> List[Dict[str, Any]]:
    """Extract SAM user/group docs from walked records (incl. mocked member lists)."""
    docs: List[Dict[str, Any]] = []
    rid_to_user: Dict[int, str] = {}
    users_seen: set[str] = set()

    for record in records:
        key_path = sanitize_reg_str(record.get("key_path")).replace("/", "\\")
        names_match = _SAM_NAMES_RE.search(key_path)
        if names_match and record.get("type") in ("key", "value"):
            username = names_match.group(1)
            if username.lower() in users_seen:
                continue
            users_seen.add(username.lower())
            rid = None
            if record.get("type") == "value" and not sanitize_reg_str(record.get("value_name")):
                # Default value type may encode RID; prefer numeric data.
                data = record.get("data")
                try:
                    rid = int(data)
                except (TypeError, ValueError):
                    rid = None
            if rid is not None:
                rid_to_user[rid] = username
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_SAM_USER,
                    source=SOURCE_SAM,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=record.get("@timestamp")
                    if isinstance(record.get("@timestamp"), str)
                    else None,
                    extra={
                        "sid": record.get("sid"),
                        "username": username,
                        "rid": rid,
                        "key_path": key_path,
                    },
                )
            )

    # Group membership from Aliases keys with Members / member_sids values.
    group_acc: Dict[str, Dict[str, Any]] = {}
    for record in records:
        if record.get("type") != "value":
            continue
        key_path = sanitize_reg_str(record.get("key_path")).replace("/", "\\")
        alias_match = _SAM_ALIAS_RE.search(key_path)
        if not alias_match:
            continue
        alias_key = alias_match.group(0)
        entry = group_acc.setdefault(
            alias_key,
            {
                "group_name": alias_match.group(1),
                "member_sids": [],
                "member_names": [],
                "key_path": key_path,
                "@timestamp": record.get("@timestamp"),
            },
        )
        vname = sanitize_reg_str(record.get("value_name")).lower()
        data = record.get("data")
        if vname in ("group_name", "name") and data:
            entry["group_name"] = sanitize_reg_str(data)
        elif vname in ("members", "member_sids", "c"):
            entry["member_sids"] = _sids_from_binary_blob(data)
        elif vname == "member_names" and data:
            if isinstance(data, list):
                entry["member_names"] = [sanitize_reg_str(x) for x in data]
            else:
                entry["member_names"] = [
                    p.strip() for p in sanitize_reg_str(data).split(",") if p.strip()
                ]
        elif vname == "sid" and data:
            entry["sid"] = sanitize_reg_str(data)

    for payload in group_acc.values():
        if not payload["member_sids"] and not payload["member_names"]:
            # Still emit group presence when only the alias key existed.
            if payload["group_name"] in ("", None):
                continue
        ts = payload.pop("@timestamp", None)
        if not payload.get("member_names") and rid_to_user and payload["member_sids"]:
            names = []
            for msid in payload["member_sids"]:
                try:
                    rid = int(str(msid).split("-")[-1])
                except ValueError:
                    continue
                if rid in rid_to_user:
                    names.append(rid_to_user[rid])
            payload["member_names"] = names
        docs.append(
            _base_doc(
                identity_doc_type=DOC_SAM_GROUP,
                source=SOURCE_SAM,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=ts if isinstance(ts, str) else None,
                extra=payload,
            )
        )
    return docs


def extract_sam_from_hive(
    hive,
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "SAM",
) -> List[Dict[str, Any]]:
    """Extract SAM users/groups via YARP ``find_key``."""
    docs: List[Dict[str, Any]] = []
    machine_sid = None
    rid_to_user: Dict[int, str] = {}

    try:
        account = hive.find_key(r"SAM\Domains\Account")
    except Exception:
        account = None
    if account is None:
        try:
            account = hive.find_key(r"Domains\Account")
        except Exception:
            account = None

    if account is not None:
        machine_sid = _machine_sid_from_f_value(_yarp_value_data(account, "F"))
        try:
            users = account.subkey("Users")
        except Exception:
            users = None
        if users is not None:
            try:
                names = users.subkey("Names")
            except Exception:
                names = None
            if names is not None:
                try:
                    name_keys = list(names.subkeys())
                except Exception:
                    name_keys = []
                for nk in name_keys:
                    try:
                        username = nk.name()
                    except Exception:
                        continue
                    if not username:
                        continue
                    rid = None
                    try:
                        default = nk.value("")
                        if default is not None:
                            # SAM stores RID in the value type field.
                            rid = default.type()
                    except Exception:
                        rid = None
                    if isinstance(rid, int):
                        rid_to_user[rid] = username
                    sid = _compose_sid(machine_sid, rid if isinstance(rid, int) else None)
                    docs.append(
                        _base_doc(
                            identity_doc_type=DOC_SAM_USER,
                            source=SOURCE_SAM,
                            case_name=case_name,
                            system_name=system_name,
                            hive_type=hive_type,
                            timestamp=_yarp_timestamp(nk),
                            extra={
                                "sid": sid,
                                "username": username,
                                "rid": rid if isinstance(rid, int) else None,
                                "key_path": nk.path() if hasattr(nk, "path") else username,
                            },
                        )
                    )

    for domain in ("Builtin", "Account"):
        try:
            aliases = hive.find_key(rf"SAM\Domains\{domain}\Aliases")
        except Exception:
            aliases = None
        if aliases is None:
            try:
                aliases = hive.find_key(rf"Domains\{domain}\Aliases")
            except Exception:
                aliases = None
        if aliases is None:
            continue
        try:
            alias_keys = list(aliases.subkeys())
        except Exception:
            alias_keys = []
        for ak in alias_keys:
            try:
                alias_name = ak.name()
            except Exception:
                continue
            c_data = _yarp_value_data(ak, "C")
            member_sids = _sids_from_binary_blob(c_data)
            # Prefer classname or parsed name when present.
            group_name = alias_name
            try:
                classname = ak.classname()
                if classname:
                    group_name = sanitize_reg_str(classname)
            except Exception:
                pass
            member_names = []
            for msid in member_sids:
                try:
                    rid = int(msid.split("-")[-1])
                except ValueError:
                    continue
                if rid in rid_to_user:
                    member_names.append(rid_to_user[rid])
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_SAM_GROUP,
                    source=SOURCE_SAM,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=_yarp_timestamp(ak),
                    extra={
                        "group_name": group_name,
                        "sid": None,
                        "member_sids": member_sids,
                        "member_names": member_names,
                        "key_path": ak.path() if hasattr(ak, "path") else alias_name,
                    },
                )
            )
    return docs


# ---------------------------------------------------------------------------
# NTUSER Terminal Server Client + ownership
# ---------------------------------------------------------------------------


def extract_ntuser_profile_doc(
    *,
    case_name: str,
    system_name: str,
    source_path: str = "",
    hive_type: str = "NTUSER",
) -> Optional[Dict[str, Any]]:
    """Emit ownership/profile path doc when NTUSER evidence path is known."""
    username = username_from_ntuser_source_path(source_path)
    if not username:
        return None
    profile_path = f"C:\\Users\\{username}"
    return _base_doc(
        identity_doc_type=DOC_NTUSER_PROFILE,
        source=SOURCE_NTUSER,
        case_name=case_name,
        system_name=system_name,
        hive_type=hive_type,
        extra={
            "username": username,
            "profile_image_path": profile_path,
            "source_path": source_path,
        },
    )


def extract_tsc_from_tree(
    tree: Dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "NTUSER",
) -> List[Dict[str, Any]]:
    """Extract TSC destination docs from a mocked NTUSER key tree."""
    docs: List[Dict[str, Any]] = []
    tsc = _tree_navigate(tree, ["Software", "Microsoft", "Terminal Server Client"])
    if tsc is None:
        tsc = _tree_navigate(tree, ["Microsoft", "Terminal Server Client"])
    if tsc is None:
        return docs

    default = _tree_child(tsc, "Default")
    mru_hosts: Dict[str, int] = {}
    if default:
        for name, data in _tree_values(default).items():
            if not re.fullmatch(r"(?i)MRU[0-9]", name):
                continue
            host = sanitize_reg_str(data)
            if not host:
                continue
            try:
                idx = int(name[3:])
            except ValueError:
                idx = None
            mru_hosts[host.lower()] = idx if idx is not None else -1
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_TSC_DESTINATION,
                    source=SOURCE_TSC,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=_tree_timestamp(default),
                    extra={
                        "host": host,
                        "mru_index": idx,
                        "username_hint": None,
                        "cert_hash": None,
                        "last_write": _tree_timestamp(default),
                    },
                )
            )

    servers = _tree_child(tsc, "Servers")
    if servers:
        for host, node in _tree_subkeys(servers):
            values = _tree_values(node)
            hint = sanitize_reg_str(values.get("UsernameHint", "")) or None
            cert = sanitize_reg_str(values.get("CertHash", "")) or None
            if isinstance(values.get("CertHash"), (bytes, bytearray)):
                cert = bytes(values["CertHash"]).hex()
            last_write = _tree_timestamp(node)
            mru_index = mru_hosts.get(host.lower())
            # Replace MRU-only stub when Servers entry exists for same host.
            docs = [
                d
                for d in docs
                if not (
                    d.get("identity_doc_type") == DOC_TSC_DESTINATION
                    and sanitize_reg_str(d.get("host")).lower() == host.lower()
                    and not d.get("username_hint")
                    and not d.get("cert_hash")
                )
            ]
            docs.append(
                _base_doc(
                    identity_doc_type=DOC_TSC_DESTINATION,
                    source=SOURCE_TSC,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                    timestamp=last_write,
                    extra={
                        "host": host,
                        "username_hint": hint,
                        "cert_hash": cert,
                        "mru_index": mru_index,
                        "last_write": last_write,
                        "key_path": rf"Software\Microsoft\Terminal Server Client\Servers\{host}",
                    },
                )
            )
    return docs


def extract_tsc_from_records(
    records: List[Dict[str, Any]],
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "NTUSER",
) -> List[Dict[str, Any]]:
    """Extract TSC destinations from walked NTUSER value records."""
    mru: Dict[str, Dict[str, Any]] = {}
    servers: Dict[str, Dict[str, Any]] = {}

    for record in records:
        if record.get("type") != "value":
            continue
        key_path = sanitize_reg_str(record.get("key_path")).replace("/", "\\")
        vname = sanitize_reg_str(record.get("value_name"))
        data = sanitize_reg_str(record.get("data"))
        ts = record.get("@timestamp") if isinstance(record.get("@timestamp"), str) else None

        if _TSC_DEFAULT_RE.search(key_path) and re.fullmatch(r"(?i)MRU[0-9]", vname):
            host = data
            if not host:
                continue
            try:
                idx = int(vname[3:])
            except ValueError:
                idx = None
            mru[host.lower()] = {
                "host": host,
                "mru_index": idx,
                "@timestamp": ts,
            }
            continue

        server_match = _TSC_SERVER_RE.search(key_path)
        if server_match:
            host = server_match.group(1)
            entry = servers.setdefault(
                host.lower(),
                {
                    "host": host,
                    "username_hint": None,
                    "cert_hash": None,
                    "last_write": ts,
                    "key_path": key_path,
                },
            )
            if vname.lower() == "usernamehint" and data:
                entry["username_hint"] = data
            elif vname.lower() == "certhash" and data:
                entry["cert_hash"] = data
            if ts:
                entry["last_write"] = ts

    docs: List[Dict[str, Any]] = []
    seen_hosts: set[str] = set()
    for key, entry in servers.items():
        seen_hosts.add(key)
        mru_meta = mru.get(key, {})
        docs.append(
            _base_doc(
                identity_doc_type=DOC_TSC_DESTINATION,
                source=SOURCE_TSC,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=entry.get("last_write") or mru_meta.get("@timestamp"),
                extra={
                    "host": entry["host"],
                    "username_hint": entry.get("username_hint"),
                    "cert_hash": entry.get("cert_hash"),
                    "mru_index": mru_meta.get("mru_index"),
                    "last_write": entry.get("last_write"),
                    "key_path": entry.get("key_path"),
                },
            )
        )
    for key, entry in mru.items():
        if key in seen_hosts:
            continue
        docs.append(
            _base_doc(
                identity_doc_type=DOC_TSC_DESTINATION,
                source=SOURCE_TSC,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=entry.get("@timestamp"),
                extra={
                    "host": entry["host"],
                    "username_hint": None,
                    "cert_hash": None,
                    "mru_index": entry.get("mru_index"),
                    "last_write": entry.get("@timestamp"),
                },
            )
        )
    return docs


def extract_tsc_from_hive(
    hive,
    *,
    case_name: str,
    system_name: str,
    hive_type: str = "NTUSER",
) -> List[Dict[str, Any]]:
    """Extract TSC destinations via YARP ``find_key``."""
    host_docs: Dict[str, Dict[str, Any]] = {}
    mru_hosts: Dict[str, int] = {}
    try:
        default = hive.find_key(r"Software\Microsoft\Terminal Server Client\Default")
    except Exception:
        default = None
    if default is not None:
        try:
            values = list(default.values())
        except Exception:
            values = []
        for value in values:
            try:
                name = value.name() or ""
            except Exception:
                continue
            if not re.fullmatch(r"(?i)MRU[0-9]", name):
                continue
            try:
                host = sanitize_reg_str(value.data())
            except Exception:
                continue
            if not host:
                continue
            try:
                idx = int(name[3:])
            except ValueError:
                idx = None
            if idx is not None:
                mru_hosts[host.lower()] = idx
            host_docs[host.lower()] = _base_doc(
                identity_doc_type=DOC_TSC_DESTINATION,
                source=SOURCE_TSC,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
                timestamp=_yarp_timestamp(default),
                extra={
                    "host": host,
                    "mru_index": idx,
                    "username_hint": None,
                    "cert_hash": None,
                    "last_write": _yarp_timestamp(default),
                },
            )

    try:
        servers = hive.find_key(r"Software\Microsoft\Terminal Server Client\Servers")
    except Exception:
        servers = None
    if servers is None:
        return list(host_docs.values())

    try:
        server_keys = list(servers.subkeys())
    except Exception:
        server_keys = []

    for sk in server_keys:
        try:
            host = sk.name()
        except Exception:
            continue
        if not host:
            continue
        hint = sanitize_reg_str(_yarp_value_data(sk, "UsernameHint")) or None
        cert_raw = _yarp_value_data(sk, "CertHash")
        if isinstance(cert_raw, (bytes, bytearray)):
            cert = bytes(cert_raw).hex()
        else:
            cert = sanitize_reg_str(cert_raw) or None
        last_write = _yarp_timestamp(sk)
        host_docs[host.lower()] = _base_doc(
            identity_doc_type=DOC_TSC_DESTINATION,
            source=SOURCE_TSC,
            case_name=case_name,
            system_name=system_name,
            hive_type=hive_type,
            timestamp=last_write,
            extra={
                "host": host,
                "username_hint": hint,
                "cert_hash": cert,
                "mru_index": mru_hosts.get(host.lower()),
                "last_write": last_write,
                "key_path": sk.path() if hasattr(sk, "path") else host,
            },
        )
    return list(host_docs.values())


# ---------------------------------------------------------------------------
# Host RDP policy (SYSTEM + SOFTWARE Policies)
# ---------------------------------------------------------------------------


def extract_host_rdp_policy_from_tree(
    tree: Dict[str, Any],
    *,
    case_name: str,
    system_name: str,
    hive_type: str,
) -> List[Dict[str, Any]]:
    """Extract host RDP policy docs from SYSTEM or SOFTWARE policy trees."""
    extra: Dict[str, Any] = {}
    timestamp = None

    if hive_type == "SYSTEM":
        ts_key = None
        for cs in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
            ts_key = _tree_navigate(tree, [cs, "Control", "Terminal Server"])
            if ts_key:
                break
        if ts_key:
            values = _tree_values(ts_key)
            if "fDenyTSConnections" in values:
                try:
                    extra["f_deny_ts_connections"] = int(values["fDenyTSConnections"])
                except (TypeError, ValueError):
                    extra["f_deny_ts_connections"] = values["fDenyTSConnections"]
            timestamp = _tree_timestamp(ts_key)
            rdp_tcp = _tree_navigate(ts_key, ["WinStations", "RDP-Tcp"])
            if rdp_tcp:
                port = _tree_values(rdp_tcp).get("PortNumber")
                if port is not None:
                    try:
                        extra["rdp_port"] = int(port)
                    except (TypeError, ValueError):
                        extra["rdp_port"] = port
                timestamp = _tree_timestamp(rdp_tcp) or timestamp

    if hive_type == "SOFTWARE":
        policy = _tree_navigate(tree, ["Policies", "Microsoft", "Windows NT", "Terminal Services"])
        if policy:
            values = _tree_values(policy)
            if values:
                extra["policy_values"] = {
                    sanitize_reg_str(k): sanitize_reg_str(v)
                    if not isinstance(v, (int, float, bool))
                    else v
                    for k, v in values.items()
                }
            timestamp = _tree_timestamp(policy)

    if not extra:
        return []
    return [
        _base_doc(
            identity_doc_type=DOC_HOST_RDP_POLICY,
            source=SOURCE_HOST_RDP,
            case_name=case_name,
            system_name=system_name,
            hive_type=hive_type,
            timestamp=timestamp,
            extra=extra,
        )
    ]


def extract_host_rdp_policy_from_records(
    records: List[Dict[str, Any]],
    *,
    case_name: str,
    system_name: str,
    hive_type: str,
) -> List[Dict[str, Any]]:
    """Extract host RDP policy from walked SYSTEM/SOFTWARE value records."""
    extra: Dict[str, Any] = {}
    timestamp = None
    policy_values: Dict[str, Any] = {}

    for record in records:
        if record.get("type") != "value":
            continue
        key_path = sanitize_reg_str(record.get("key_path")).replace("/", "\\")
        vname = sanitize_reg_str(record.get("value_name"))
        data = record.get("data")
        ts = record.get("@timestamp") if isinstance(record.get("@timestamp"), str) else None

        if hive_type == "SYSTEM":
            if _TS_CONTROL_RE.search(key_path) and vname.lower() == "fdenytsconnections":
                try:
                    extra["f_deny_ts_connections"] = int(sanitize_reg_str(data))
                except (TypeError, ValueError):
                    extra["f_deny_ts_connections"] = sanitize_reg_str(data)
                timestamp = ts or timestamp
            elif _RDP_TCP_RE.search(key_path) and vname.lower() == "portnumber":
                try:
                    extra["rdp_port"] = int(sanitize_reg_str(data))
                except (TypeError, ValueError):
                    extra["rdp_port"] = sanitize_reg_str(data)
                timestamp = ts or timestamp

        if hive_type == "SOFTWARE" and _TS_POLICY_RE.search(key_path):
            policy_values[vname] = sanitize_reg_str(data)
            timestamp = ts or timestamp

    if policy_values:
        extra["policy_values"] = policy_values
    if not extra:
        return []
    return [
        _base_doc(
            identity_doc_type=DOC_HOST_RDP_POLICY,
            source=SOURCE_HOST_RDP,
            case_name=case_name,
            system_name=system_name,
            hive_type=hive_type,
            timestamp=timestamp,
            extra=extra,
        )
    ]


def extract_host_rdp_policy_from_hive(
    hive,
    *,
    case_name: str,
    system_name: str,
    hive_type: str,
) -> List[Dict[str, Any]]:
    """Extract host RDP policy via YARP ``find_key``."""
    extra: Dict[str, Any] = {}
    timestamp = None

    if hive_type == "SYSTEM":
        ts_key = None
        for cs in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
            try:
                ts_key = hive.find_key(rf"{cs}\Control\Terminal Server")
            except Exception:
                ts_key = None
            if ts_key is not None:
                break
        if ts_key is not None:
            deny = _yarp_value_data(ts_key, "fDenyTSConnections")
            if deny is not None:
                try:
                    extra["f_deny_ts_connections"] = int(deny)
                except (TypeError, ValueError):
                    extra["f_deny_ts_connections"] = deny
            timestamp = _yarp_timestamp(ts_key)
            try:
                rdp_tcp = ts_key.subkey("WinStations")
                rdp_tcp = rdp_tcp.subkey("RDP-Tcp") if rdp_tcp else None
            except Exception:
                rdp_tcp = None
            if rdp_tcp is None:
                try:
                    rdp_tcp = hive.find_key(
                        r"ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp"
                    )
                except Exception:
                    rdp_tcp = None
            if rdp_tcp is not None:
                port = _yarp_value_data(rdp_tcp, "PortNumber")
                if port is not None:
                    try:
                        extra["rdp_port"] = int(port)
                    except (TypeError, ValueError):
                        extra["rdp_port"] = port
                timestamp = _yarp_timestamp(rdp_tcp) or timestamp

    if hive_type == "SOFTWARE":
        try:
            policy = hive.find_key(r"Policies\Microsoft\Windows NT\Terminal Services")
        except Exception:
            policy = None
        if policy is not None:
            policy_values: Dict[str, Any] = {}
            try:
                values = list(policy.values())
            except Exception:
                values = []
            for value in values:
                try:
                    name = value.name() or ""
                    raw = value.data()
                except Exception:
                    continue
                if not name:
                    continue
                if isinstance(raw, (bytes, bytearray)):
                    policy_values[name] = sanitize_reg_str(raw)
                else:
                    policy_values[name] = raw
            if policy_values:
                extra["policy_values"] = policy_values
            timestamp = _yarp_timestamp(policy)

    if not extra:
        return []
    return [
        _base_doc(
            identity_doc_type=DOC_HOST_RDP_POLICY,
            source=SOURCE_HOST_RDP,
            case_name=case_name,
            system_name=system_name,
            hive_type=hive_type,
            timestamp=timestamp,
            extra=extra,
        )
    ]


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def extract_identity_docs_from_tree(
    tree: Dict[str, Any],
    *,
    hive_type: str,
    case_name: str,
    system_name: str,
    source_path: str = "",
) -> List[Dict[str, Any]]:
    """Extract identity enrichment docs from a mocked nested key tree."""
    hive_type = (hive_type or "").upper()
    docs: List[Dict[str, Any]] = []
    if hive_type == "SOFTWARE":
        docs.extend(
            extract_profilelist_from_tree(tree, case_name=case_name, system_name=system_name)
        )
        docs.extend(
            extract_host_rdp_policy_from_tree(
                tree,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
            )
        )
    elif hive_type == "SAM":
        docs.extend(extract_sam_from_tree(tree, case_name=case_name, system_name=system_name))
    elif hive_type == "NTUSER":
        profile = extract_ntuser_profile_doc(
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
        )
        if profile:
            docs.append(profile)
        docs.extend(extract_tsc_from_tree(tree, case_name=case_name, system_name=system_name))
    elif hive_type == "SYSTEM":
        docs.extend(
            extract_host_rdp_policy_from_tree(
                tree,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
            )
        )
    return docs


def extract_identity_docs_from_records(
    records: List[Dict[str, Any]],
    *,
    hive_type: str,
    case_name: str,
    system_name: str,
    source_path: str = "",
) -> List[Dict[str, Any]]:
    """Extract identity enrichment docs from walked key/value records."""
    hive_type = (hive_type or "").upper()
    raw = [
        r for r in records if r.get("type") in ("key", "value") and not r.get("identity_doc_type")
    ]
    docs: List[Dict[str, Any]] = []
    if hive_type == "SOFTWARE":
        docs.extend(
            extract_profilelist_from_records(raw, case_name=case_name, system_name=system_name)
        )
        docs.extend(
            extract_host_rdp_policy_from_records(
                raw,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
            )
        )
    elif hive_type == "SAM":
        docs.extend(extract_sam_from_records(raw, case_name=case_name, system_name=system_name))
    elif hive_type == "NTUSER":
        profile = extract_ntuser_profile_doc(
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
        )
        if profile:
            docs.append(profile)
        docs.extend(extract_tsc_from_records(raw, case_name=case_name, system_name=system_name))
    elif hive_type == "SYSTEM":
        docs.extend(
            extract_host_rdp_policy_from_records(
                raw,
                case_name=case_name,
                system_name=system_name,
                hive_type=hive_type,
            )
        )
    return docs


def extract_identity_docs_from_hive(
    hive,
    *,
    hive_type: str,
    case_name: str,
    system_name: str,
    source_path: str = "",
) -> List[Dict[str, Any]]:
    """Extract identity enrichment docs from an open YARP hive."""
    hive_type = (hive_type or "").upper()
    docs: List[Dict[str, Any]] = []
    try:
        if hive_type == "SOFTWARE":
            docs.extend(
                extract_profilelist_from_hive(hive, case_name=case_name, system_name=system_name)
            )
            docs.extend(
                extract_host_rdp_policy_from_hive(
                    hive,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                )
            )
        elif hive_type == "SAM":
            docs.extend(extract_sam_from_hive(hive, case_name=case_name, system_name=system_name))
        elif hive_type == "NTUSER":
            profile = extract_ntuser_profile_doc(
                case_name=case_name,
                system_name=system_name,
                source_path=source_path,
            )
            if profile:
                docs.append(profile)
            docs.extend(extract_tsc_from_hive(hive, case_name=case_name, system_name=system_name))
        elif hive_type == "SYSTEM":
            docs.extend(
                extract_host_rdp_policy_from_hive(
                    hive,
                    case_name=case_name,
                    system_name=system_name,
                    hive_type=hive_type,
                )
            )
    except Exception as exc:
        logger.warning("Identity hive extraction failed (%s): %s", hive_type, exc)
    return docs


def extract_identity_docs(
    *,
    hive_type: str,
    case_name: str,
    system_name: str,
    hive=None,
    key_tree: Optional[Dict[str, Any]] = None,
    records: Optional[List[Dict[str, Any]]] = None,
    source_path: str = "",
) -> List[Dict[str, Any]]:
    """Unified extractor: hive → key_tree → walked records (first non-empty path)."""
    hive_type = (hive_type or "").upper()
    if hive_type not in IDENTITY_HIVE_TYPES:
        return []

    if hive is not None:
        docs = extract_identity_docs_from_hive(
            hive,
            hive_type=hive_type,
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
        )
        if docs:
            return docs

    if key_tree is not None:
        docs = extract_identity_docs_from_tree(
            key_tree,
            hive_type=hive_type,
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
        )
        if docs:
            return docs

    if records is not None:
        return extract_identity_docs_from_records(
            records,
            hive_type=hive_type,
            case_name=case_name,
            system_name=system_name,
            source_path=source_path,
        )
    return []
