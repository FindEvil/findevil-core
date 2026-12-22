"""Aggregate Windows Firewall rules from ES registry + recent EVTX policy changes."""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from elasticsearch import Elasticsearch

from processor.parsers.registry.firewall_rules import (
    is_firewall_profile_key,
    is_firewall_rules_key,
    parse_firewall_rule_sz,
    parse_profile_value,
    prefer_control_set_rank,
    profile_name_from_key_path,
)

logger = logging.getLogger(__name__)

FIREWALL_RULES_CAP = 2000
RECENT_CHANGES_CAP = 50
FIREWALL_EVENT_IDS = [4946, 4947, 4948, 4950, 4954, 4956, 4957, 4958]
FIREWALL_EVENT_IDS_STR = [str(i) for i in FIREWALL_EVENT_IDS]

_EVENT_ACTIVITY = {
    4946: "create",
    4947: "update",
    4948: "delete",
    4950: "other",
    4954: "other",
    4956: "other",
    4957: "other",
    4958: "other",
}

_EVENT_SUMMARY = {
    4946: "Windows Firewall rule added",
    4947: "Windows Firewall rule modified",
    4948: "Windows Firewall rule deleted",
    4950: "Windows Firewall setting changed",
    4954: "Windows Firewall Group Policy settings applied",
    4956: "Windows Firewall active profile changed",
    4957: "Windows Firewall did not apply a rule",
    4958: "Windows Firewall rule apply error",
}

_SELECT_CURRENT_RE = re.compile(r"(^|\\)Select$", re.IGNORECASE)

# Suffixes under SharedAccess (Parameters = active policy; Defaults = store).
_FIREWALL_RULES_SUFFIXES = (
    r"Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
    r"Services\SharedAccess\Defaults\FirewallPolicy\FirewallRules",
)
_FIREWALL_PROFILE_SUFFIXES = (
    r"Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
    r"Services\SharedAccess\Parameters\FirewallPolicy\PrivateProfile",
    r"Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    r"Services\SharedAccess\Defaults\FirewallPolicy\DomainProfile",
    r"Services\SharedAccess\Defaults\FirewallPolicy\PrivateProfile",
    r"Services\SharedAccess\Defaults\FirewallPolicy\PublicProfile",
)


def es_wildcard_literal(fragment: str) -> str:
    """Escape a literal path fragment for an Elasticsearch wildcard query.

    In ES wildcards, ``\\``, ``*``, and ``?`` are special. Registry ``key_path``
    values use backslashes, so each ``\\`` in the stored path must be ``\\\\``
    in the wildcard pattern string.
    """
    return fragment.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def wildcard_key_path_suffix(suffix: str) -> dict[str, Any]:
    """Build a wildcard clause matching key_path ending with the given suffix."""
    return {"wildcard": {"key_path": f"*{es_wildcard_literal(suffix)}"}}


def system_name_filter(system_names: Sequence[str]) -> dict[str, Any]:
    """Match any known system_name alias (name / hostname / folder_path)."""
    names = [n for n in dict.fromkeys(system_names) if n]
    if not names:
        return {"match_none": {}}
    if len(names) == 1:
        return {"term": {"system_name": names[0]}}
    return {"terms": {"system_name": names}}


def case_name_filter(case_names: Sequence[str]) -> dict[str, Any]:
    """Match the tenant's immutable Elasticsearch ``case_name`` key."""
    names = [n for n in dict.fromkeys(case_names) if n]
    if not names:
        return {"match_none": {}}
    if len(names) == 1:
        return {"term": {"case_name": names[0]}}
    return {"terms": {"case_name": names}}


def resolve_system_names_for_es(system: Any) -> List[str]:
    """Collect ES ``system_name`` candidates from a System model instance."""
    out: List[str] = []
    for attr in ("es_system_name", "name", "hostname", "folder_path"):
        val = getattr(system, attr, None)
        if isinstance(val, str) and val.strip():
            out.append(val.strip())
    return list(dict.fromkeys(out))


def resolve_case_names_for_es(organization: Any) -> List[str]:
    """Return the single ES ``case_name`` key for an Organization (tenant isolation)."""
    from processor.identity_artifacts import get_case_name_for_es

    return [get_case_name_for_es(organization)]


def query_select_current_control_set(
    es: Elasticsearch, case_names: Sequence[str], system_names: Sequence[str]
) -> Optional[str]:
    """Return ControlSet00N from Select\\Current when present in registry index."""
    body = {
        "size": 20,
        "query": {
            "bool": {
                "filter": [
                    case_name_filter(case_names),
                    system_name_filter(system_names),
                    {"term": {"type": "value"}},
                    {"term": {"value_name": "Current"}},
                    {"wildcard": {"key_path": f"*{es_wildcard_literal('Select')}"}},
                ]
            }
        },
    }
    try:
        resp = es.search(
            index="registry", body=body, ignore_unavailable=True, allow_no_indices=True
        )
    except Exception:
        logger.exception("firewall_inventory: Select\\Current query failed")
        return None
    for hit in resp.get("hits", {}).get("hits", []):
        src = hit.get("_source") or {}
        key_path = str(src.get("key_path") or "")
        if not _SELECT_CURRENT_RE.search(key_path.replace("/", "\\")):
            continue
        raw = str(src.get("data") or "").strip().replace("\x00", "")
        try:
            n = int(raw)
        except (TypeError, ValueError):
            continue
        return f"ControlSet{n:03d}"
    return None


def query_firewall_rule_hits(
    es: Elasticsearch,
    case_names: Sequence[str],
    system_names: Sequence[str],
    *,
    size: int = FIREWALL_RULES_CAP,
) -> List[Dict[str, Any]]:
    body = {
        "size": size,
        "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
        "query": {
            "bool": {
                "filter": [
                    case_name_filter(case_names),
                    system_name_filter(system_names),
                    {"term": {"type": "value"}},
                    {
                        "bool": {
                            "should": [
                                wildcard_key_path_suffix(s) for s in _FIREWALL_RULES_SUFFIXES
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }
    try:
        resp = es.search(
            index="registry", body=body, ignore_unavailable=True, allow_no_indices=True
        )
    except Exception:
        logger.exception("firewall_inventory: FirewallRules query failed")
        return []
    return [h.get("_source") or {} for h in resp.get("hits", {}).get("hits", [])]


def query_firewall_profile_hits(
    es: Elasticsearch, case_names: Sequence[str], system_names: Sequence[str]
) -> List[Dict[str, Any]]:
    body = {
        "size": 200,
        "query": {
            "bool": {
                "filter": [
                    case_name_filter(case_names),
                    system_name_filter(system_names),
                    {"term": {"type": "value"}},
                    {
                        "bool": {
                            "should": [
                                wildcard_key_path_suffix(s) for s in _FIREWALL_PROFILE_SUFFIXES
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }
    try:
        resp = es.search(
            index="registry", body=body, ignore_unavailable=True, allow_no_indices=True
        )
    except Exception:
        logger.exception("firewall_inventory: profile query failed")
        return []
    return [h.get("_source") or {} for h in resp.get("hits", {}).get("hits", [])]


def _is_os_stock_rule(r: Dict[str, Any]) -> bool:
    """True for noisy Windows built-in rules (resource DLL names / SystemRoot apps)."""
    name = str(r.get("name") or "")
    if name.startswith("@"):
        return True
    app = str(r.get("app") or "").lower().replace("/", "\\")
    if not app:
        return False
    stock_markers = (
        "%systemroot%\\",
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "system32\\svchost.exe",
    )
    return any(m in app for m in stock_markers)


def _is_third_party_app(r: Dict[str, Any]) -> bool:
    app = str(r.get("app") or "").lower().replace("/", "\\")
    if not app or _is_os_stock_rule(r):
        return False
    markers = (
        "\\program files\\",
        "\\program files (x86)\\",
        "\\programdata\\",
        "\\users\\",
        "\\appdata\\",
    )
    return any(m in app for m in markers)


def dedupe_firewall_rules(
    hits: List[Dict[str, Any]], preferred_control_set: Optional[str]
) -> Tuple[List[Dict[str, Any]], bool]:
    """Parse and dedupe by rule GUID; prefer preferred control set then newest timestamp."""
    truncated = len(hits) >= FIREWALL_RULES_CAP
    # rule_id → (composite rank, timestamp, parsed rule)
    best: Dict[str, Tuple[Tuple[int, int, str], str, Dict[str, Any]]] = {}
    for src in hits:
        key_path = str(src.get("key_path") or "")
        if not is_firewall_rules_key(key_path):
            continue
        value_name = str(src.get("value_name") or "")
        data = str(src.get("data") or "")
        parsed = parse_firewall_rule_sz(data, value_name=value_name, key_path=key_path)
        parsed["@timestamp"] = src.get("@timestamp")
        # Prefer Parameters over Defaults when both exist for the same GUID.
        path_l = key_path.replace("/", "\\").lower()
        store_rank = 0 if "\\parameters\\firewallpolicy\\firewallrules" in path_l else 1
        rule_id = (parsed.get("rule_id") or value_name or data[:32] or "").upper()
        rank = prefer_control_set_rank(parsed.get("control_set"), preferred_control_set)
        # Composite: control-set preference, then Parameters vs Defaults, then timestamp
        composite = (rank[0], store_rank, rank[1])
        ts = str(src.get("@timestamp") or "")
        prev = best.get(rule_id)
        if prev is None or composite < prev[0] or (composite == prev[0] and ts > prev[1]):
            best[rule_id] = (composite, ts, parsed)

    rules = [item[2] for item in best.values()]
    # When Select\\Current is known, show only that control set (current policy).
    # Do not fall back to other control sets when the current set has no ingested rules —
    # that would show stale policy from a non-active boot configuration.
    if preferred_control_set:
        preferred_l = preferred_control_set.lower()
        rules = [r for r in rules if (r.get("control_set") or "").lower() == preferred_l]

    # Sort: active → allow-in → third-party apps → non-stock → name
    def sort_key(r: Dict[str, Any]) -> Tuple:
        active = 0 if r.get("active") is True else 1
        allow_in = 0 if (r.get("action") == "Allow" and r.get("direction") == "In") else 1
        third_party = 0 if _is_third_party_app(r) else 1
        stock = 1 if _is_os_stock_rule(r) else 0
        name = (r.get("name") or r.get("rule_id") or "").lower()
        return (active, allow_in, third_party, stock, name)

    rules.sort(key=sort_key)
    return rules, truncated


def build_profiles(
    hits: List[Dict[str, Any]], preferred_control_set: Optional[str]
) -> List[Dict[str, Any]]:
    # profile name → (rank, fields)
    acc: Dict[str, Dict[str, Any]] = {
        "Domain": {
            "name": "Domain",
            "enabled": None,
            "default_inbound": None,
            "default_outbound": None,
            "_rank": 99,
        },
        "Private": {
            "name": "Private",
            "enabled": None,
            "default_inbound": None,
            "default_outbound": None,
            "_rank": 99,
        },
        "Public": {
            "name": "Public",
            "enabled": None,
            "default_inbound": None,
            "default_outbound": None,
            "_rank": 99,
        },
    }
    for src in hits:
        key_path = str(src.get("key_path") or "")
        if not is_firewall_profile_key(key_path):
            continue
        pname = profile_name_from_key_path(key_path)
        if not pname or pname not in acc:
            continue
        from processor.parsers.registry.firewall_rules import control_set_from_key_path

        cs = control_set_from_key_path(key_path)
        rank = prefer_control_set_rank(cs, preferred_control_set)[0]
        if rank > acc[pname]["_rank"]:
            continue
        if rank < acc[pname]["_rank"]:
            acc[pname] = {
                "name": pname,
                "enabled": None,
                "default_inbound": None,
                "default_outbound": None,
                "_rank": rank,
            }
        field, value = parse_profile_value(
            str(src.get("value_name") or ""), str(src.get("data") or "")
        )
        if field in ("enabled", "default_inbound", "default_outbound"):
            acc[pname][field] = value

    out = []
    for name in ("Domain", "Private", "Public"):
        row = {k: v for k, v in acc[name].items() if k != "_rank"}
        out.append(row)
    return out


def query_recent_firewall_changes(
    es: Elasticsearch,
    case_names: Sequence[str],
    system_names: Sequence[str],
    *,
    size: int = RECENT_CHANGES_CAP,
) -> List[Dict[str, Any]]:
    body = {
        "size": size,
        "sort": [
            {"time": {"order": "desc", "unmapped_type": "long"}},
            {"@timestamp": {"order": "desc", "unmapped_type": "date"}},
        ],
        "query": {
            "bool": {
                "filter": [
                    case_name_filter(case_names),
                    system_name_filter(system_names),
                    {
                        "bool": {
                            "should": [
                                {"terms": {"metadata.event_code": FIREWALL_EVENT_IDS_STR}},
                                {"terms": {"unmapped.event_id": FIREWALL_EVENT_IDS}},
                                {"terms": {"unmapped.event_id": FIREWALL_EVENT_IDS_STR}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }
    try:
        resp = es.search(index="evtx", body=body, ignore_unavailable=True, allow_no_indices=True)
    except Exception:
        logger.exception("firewall_inventory: EVTX firewall changes query failed")
        return []

    changes: List[Dict[str, Any]] = []
    for hit in resp.get("hits", {}).get("hits", []):
        src = hit.get("_source") or {}
        unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
        meta = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
        eid_raw = unmapped.get("event_id")
        if eid_raw is None:
            eid_raw = meta.get("event_code")
        try:
            event_id = int(eid_raw)
        except (TypeError, ValueError):
            continue
        if event_id not in _EVENT_ACTIVITY:
            continue
        activity = unmapped.get("firewall_change_activity") or _EVENT_ACTIVITY[event_id]
        time_val = src.get("@timestamp")
        if not time_val and src.get("time") is not None:
            try:
                # OCSF time is unix ms
                from datetime import datetime, timezone

                time_val = (
                    datetime.fromtimestamp(int(src["time"]) / 1000.0, tz=timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z")
                )
            except (TypeError, ValueError, OSError):
                time_val = None
        actor = None
        actor_obj = src.get("actor") if isinstance(src.get("actor"), dict) else {}
        user = actor_obj.get("user") if isinstance(actor_obj.get("user"), dict) else {}
        if user.get("name"):
            domain = user.get("domain")
            actor = f"{domain}\\{user['name']}" if domain else str(user["name"])
        rule_name = unmapped.get("firewall_rule_name")
        rule_id = unmapped.get("firewall_rule_id")
        if not rule_name or not rule_id:
            evdata = unmapped.get("evtx_event_data")
            if isinstance(evdata, dict):
                rule_name = rule_name or evdata.get("RuleName")
                rule_id = rule_id or evdata.get("RuleId") or evdata.get("RuleID")
        changes.append(
            {
                "time": time_val,
                "event_id": event_id,
                "activity": activity,
                "rule_id": rule_id,
                "rule_name": rule_name,
                "profile": unmapped.get("firewall_profile")
                or (
                    (unmapped.get("evtx_event_data") or {}).get("ProfileChanged")
                    if isinstance(unmapped.get("evtx_event_data"), dict)
                    else None
                ),
                "actor": actor,
                "summary": src.get("message") or _EVENT_SUMMARY.get(event_id),
            }
        )
    return changes


def build_firewall_inventory(
    es: Elasticsearch,
    case_name: str | Sequence[str],
    system_names: Sequence[str] | str,
) -> Dict[str, Any]:
    if isinstance(system_names, str):
        names: Sequence[str] = [system_names]
    else:
        names = system_names
    if isinstance(case_name, str):
        cases: Sequence[str] = [case_name]
    else:
        cases = case_name
    preferred = query_select_current_control_set(es, cases, names)
    rule_hits = query_firewall_rule_hits(es, cases, names)
    profile_hits = query_firewall_profile_hits(es, cases, names)
    rules, truncated = dedupe_firewall_rules(rule_hits, preferred)
    profiles = build_profiles(profile_hits, preferred)
    recent_changes = query_recent_firewall_changes(es, cases, names)

    active_count = sum(1 for r in rules if r.get("active") is True)
    allow_in_count = sum(
        1
        for r in rules
        if r.get("action") == "Allow"
        and r.get("direction") == "In"
        and r.get("active") is not False
    )
    sources: List[str] = []
    if rules or any(
        p.get("enabled") is not None
        or p.get("default_inbound") is not None
        or p.get("default_outbound") is not None
        for p in profiles
    ):
        sources.append("registry")
    if recent_changes:
        sources.append("evtx")

    return {
        "profiles": profiles,
        "rules": rules,
        "recent_changes": recent_changes,
        "meta": {
            "total": len(rules),
            "active_count": active_count,
            "allow_in_count": allow_in_count,
            "changes_count": len(recent_changes),
            "truncated": truncated,
            "sources": sources,
        },
    }
