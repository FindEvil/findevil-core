"""
Identity inventory sync: SID-first merge across EVTX / UAL / ShellBags / PowerShell / registry.

Replaces username-only OrganizationUser aggregation with OrganizationIdentity.
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from django.db import transaction
from elasticsearch import Elasticsearch

if TYPE_CHECKING:
    from .models import Organization, System

logger = logging.getLogger(__name__)

# One composite page, not a 10,000-bucket terms aggregation.
IDENTITY_COMPOSITE_PAGE = 500
IDENTITY_REGISTRY_PAGE = 200
IDENTITY_GROUP_PAGE = 200

USER_BEARING_INDICES = [
    "useraccesslogging",
    "powershell",
    "shellbags",
    "evtx",
    "activities_cache",
]
REGISTRY_INDEX = "registry"
IDENTITY_REGISTRY_DOC_TYPES = ("profilelist", "sam_user", "sam_group", "tsc_destination")

WELL_KNOWN_LOCAL_OR_AMBIGUOUS = frozenset(
    {
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "krbtgt",
        "system",
        "local service",
        "network service",
    }
)

HIGH_PRIVILEGE_ALLOWLIST = frozenset(
    {
        "SeDebugPrivilege",
        "SeTakeOwnershipPrivilege",
        "SeLoadDriverPrivilege",
        "SeImpersonatePrivilege",
        "SeTcbPrivilege",
    }
)

NULL_SID = "S-1-0-0"
_SID_PATTERN = re.compile(r"^S-\d+-\d+(-\d+)+$", re.IGNORECASE)
_UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_STRUCTURED_ARTIFACT_PATTERN = re.compile(r"\[.*0x[0-9a-f]+|\(\d+\)\s*\(\d+\)", re.IGNORECASE)
_LDAP_DN_PATTERN = re.compile(r"\b(dc|cn|ou)=[^,\\]]+", re.IGNORECASE)
_HEX_LIKE_PATTERN = re.compile(r"^[0-9a-f\s\-_,]+$", re.IGNORECASE)
_SYSTEM_SESSION_PATTERN = re.compile(
    r"^(?:font\s+driver\s+host\\umfd-\d+|window\s+manager\\dwm-\d+)$",
    re.IGNORECASE,
)

EMPTY_REASON_GROUPS = (
    "Required Event ID 4627 (group membership at logon) or SAM local group data "
    "was not present in evidence for this identity."
)
EMPTY_REASON_PRIVILEGES = (
    "Required Event ID 4672 (special privileges assigned) was not present "
    "in evidence for this identity."
)
EMPTY_REASON_RDP = (
    "Terminal Server Client history was not found — NTUSER hive may be absent, "
    "or mstsc /public may have been used (skips writing destination history)."
)


def is_valid_identity_sid(sid: str | None) -> bool:
    """Return True when sid is a real Windows SID usable as a merge key."""
    if not sid or not isinstance(sid, str):
        return False
    s = sid.strip()
    if not s or s.upper() == NULL_SID:
        return False
    return bool(_SID_PATTERN.match(s))


def is_likely_username(name: str) -> bool:
    """
    Return False if the value is clearly not a human/account username (e.g. SID, GUID,
    evtx parse artifact, LDAP DN). Used to avoid surfacing these as identities.
    """
    if not name or not isinstance(name, str):
        return False
    s = name.strip()
    if len(s) > 64:
        return False
    if _SID_PATTERN.match(s):
        return False
    if _UUID_PATTERN.match(s):
        return False
    if _STRUCTURED_ARTIFACT_PATTERN.search(s):
        return False
    if _LDAP_DN_PATTERN.search(s):
        return False
    if len(s) >= 32 and _HEX_LIKE_PATTERN.match(s):
        return False
    if _SYSTEM_SESSION_PATTERN.match(s):
        return False
    return True


def normalize_username_canonical(username: str) -> str:
    """
    Normalize DOMAIN\\user to a canonical form for merging:
    - Strip .local from the domain (e.g. contoso.local -> contoso).
    - Lowercase domain for case-insensitive matching (Windows is case-insensitive).
    """
    if not username or not isinstance(username, str):
        return (username or "").strip()
    s = username.strip()
    if "\\" in s:
        domain, user = s.split("\\", 1)
        domain_lower = domain.lower()
        if domain_lower.endswith(".local"):
            domain_clean = domain_lower[:-6]
        else:
            domain_clean = domain_lower
        return f"{domain_clean}\\{user}"
    return s.lower()


def get_es_client() -> Elasticsearch:
    """Return Elasticsearch client using Django ELASTICSEARCH_HOSTS."""
    from processor.parsers.base_parser import elasticsearch_client_from_settings

    return elasticsearch_client_from_settings()


def get_case_name_for_es(case: "Organization") -> str:
    """Return the immutable case_name value used in Elasticsearch."""
    folder = (case.folder_path or "").strip()
    if folder:
        return folder
    # Never fall back to display name — it is not globally unique across tenants.
    return f"org_{case.id}"


def get_system_name_for_es(system: "System") -> str:
    """Return the canonical system_name value used in Elasticsearch."""
    locked = (getattr(system, "es_system_name", "") or "").strip()
    if locked:
        return locked
    hostname = (getattr(system, "hostname", "") or "").strip()
    if hostname:
        return hostname
    folder = (getattr(system, "folder_path", "") or "").strip()
    if folder:
        return folder
    return (getattr(system, "name", "") or "").strip() or "unknown"


def lock_system_name_for_es(system: "System") -> str:
    """Persist and return the system's canonical Elasticsearch system_name.

    Atomic compare-and-set on empty ``es_system_name`` prevents parallel parse
    workers from splitting one triage across two ``system_name`` values.
    """
    locked = (getattr(system, "es_system_name", "") or "").strip()
    if locked:
        return locked

    from processor.models import System

    resolved = get_system_name_for_es(system)
    updated = System.objects.filter(pk=system.pk, es_system_name="").update(es_system_name=resolved)
    if updated == 0:
        existing = (
            System.objects.filter(pk=system.pk).values_list("es_system_name", flat=True).first()
            or ""
        ).strip()
        if existing:
            resolved = existing
    system.es_system_name = resolved
    return resolved


def _parse_timestamp(ts: Any) -> datetime | None:
    """Parse ES timestamp to timezone-aware datetime."""
    if ts is None:
        return None
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, (int, float)):
        if ts > 1e12:
            return datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    if isinstance(ts, str):
        try:
            if ts.endswith("Z"):
                ts = ts[:-1] + "+00:00"
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _is_valid_evidence_ts(dt: datetime | None) -> bool:
    """Return True for non-epoch evidence timestamps (filters 1970-01-01 sentinels)."""
    return dt is not None and dt.year > 1970


def _earliest_timestamp(left: datetime | None, right: datetime | None) -> datetime | None:
    if not _is_valid_evidence_ts(left):
        left = None
    if not _is_valid_evidence_ts(right):
        right = None
    if left is None:
        return right
    if right is None:
        return left
    return min(left, right)


def _latest_timestamp(left: datetime | None, right: datetime | None) -> datetime | None:
    if left is None:
        return right
    if right is None:
        return left
    return max(left, right)


def _short_username(name: str | None) -> str:
    """Return the user part of DOMAIN\\user (lowercased), or the whole name lowercased."""
    if not name or not isinstance(name, str):
        return ""
    s = name.strip()
    if not s:
        return ""
    if "\\" in s:
        return s.split("\\", 1)[1].lower()
    return s.lower()


def _candidate_short_names(cand: dict[str, Any]) -> set[str]:
    names = {normalize_username_canonical(cand.get("display_name") or "")}
    names |= {normalize_username_canonical(v) for v in (cand.get("username_variants") or [])}
    return {_short_username(n) for n in names if n and _short_username(n)}


def _candidate_systems(cand: dict[str, Any]) -> set[str]:
    return {s.lower() for s in (cand.get("system_names") or []) if s}


def _unambiguous_sid_match_for_name_row(
    display: str,
    systems: set[str],
    by_sid: dict[str, dict[str, Any]],
) -> str | None:
    """
    Find a single SID candidate that this name-only row should attach to.

    Exact canonical name match wins. Otherwise, same short username on an
    overlapping system attaches when unique (REQ-ID-013) — covers EVTX
    MACHINE\\user vs registry DOMAIN\\user for the same local/domain account.
    Well-known ambiguous short names (Administrator, Guest, …) only exact-match.
    """
    canonical = normalize_username_canonical(display)
    exact_hits: list[str] = []
    for sk, cand in by_sid.items():
        names = {normalize_username_canonical(cand.get("display_name") or "")}
        names |= {normalize_username_canonical(v) for v in (cand.get("username_variants") or [])}
        if canonical in names:
            exact_hits.append(sk)
    if len(exact_hits) == 1:
        return exact_hits[0]
    if len(exact_hits) > 1:
        return None

    short = _short_username(canonical)
    if not short or short in WELL_KNOWN_LOCAL_OR_AMBIGUOUS:
        return None

    soft_hits: list[str] = []
    for sk, cand in by_sid.items():
        if short not in _candidate_short_names(cand):
            continue
        cand_systems = _candidate_systems(cand)
        # Require host overlap when both sides know systems; allow attach when
        # one side lacks systems (registry SID row always has a host from hive path).
        if systems and cand_systems and systems.isdisjoint(cand_systems):
            continue
        soft_hits.append(sk)
    if len(soft_hits) == 1:
        return soft_hits[0]
    return None


def _empty_candidate(**overrides: Any) -> dict[str, Any]:
    base = {
        "sid": None,
        "display_name": "",
        "username_variants": [],
        "first_seen": None,
        "last_seen": None,
        "system_names": [],
        "artifact_sources": [],
        "profile_paths": [],
        "observed_groups": [],
        "observed_privileges": [],
        "rdp_destinations": [],
    }
    base.update(overrides)
    return base


def _merge_into(target: dict[str, Any], src: dict[str, Any]) -> None:
    """Merge src observation fields into target candidate (in place)."""
    if is_valid_identity_sid(src.get("sid")) and not is_valid_identity_sid(target.get("sid")):
        target["sid"] = src["sid"].strip()
    elif is_valid_identity_sid(src.get("sid")) and is_valid_identity_sid(target.get("sid")):
        # Prefer longer / more specific SID already set; keep existing on conflict
        pass

    if src.get("display_name") and (
        not target.get("display_name")
        or ("\\" not in target["display_name"] and "\\" in src["display_name"])
    ):
        target["display_name"] = src["display_name"]

    for key in ("username_variants", "system_names", "artifact_sources", "profile_paths"):
        target[key] = list(dict.fromkeys((target.get(key) or []) + (src.get(key) or [])))

    if src.get("first_seen") is not None and (
        target.get("first_seen") is None or src["first_seen"] < target["first_seen"]
    ):
        target["first_seen"] = src["first_seen"]
    if src.get("last_seen") is not None and (
        target.get("last_seen") is None or src["last_seen"] > target["last_seen"]
    ):
        target["last_seen"] = src["last_seen"]

    target["observed_groups"] = _merge_group_observations(
        target.get("observed_groups") or [], src.get("observed_groups") or []
    )
    target["observed_privileges"] = _merge_privilege_observations(
        target.get("observed_privileges") or [], src.get("observed_privileges") or []
    )
    target["rdp_destinations"] = _merge_rdp_observations(
        target.get("rdp_destinations") or [], src.get("rdp_destinations") or []
    )


def _append_unique_seen(
    target_list: list[Any],
    seen: set[Any],
    items: Iterable[Any],
) -> None:
    for item in items:
        if item not in seen:
            seen.add(item)
            target_list.append(item)


def _merge_group_into_map(by_key: dict[tuple, dict], items: Iterable[Any]) -> None:
    for obs in items:
        if not isinstance(obs, dict) or not obs.get("name"):
            continue
        key = (str(obs["name"]).lower(), str(obs.get("source") or "logon").lower())
        cur = by_key.get(key)
        if cur is None:
            by_key[key] = {
                "name": obs["name"],
                "sid": obs.get("sid"),
                "first_seen": obs.get("first_seen"),
                "last_seen": obs.get("last_seen"),
                "source": obs.get("source") or "logon",
            }
            continue
        if obs.get("sid") and not cur.get("sid"):
            cur["sid"] = obs["sid"]
        for edge in ("first_seen", "last_seen"):
            val = obs.get(edge)
            if not val:
                continue
            if edge == "first_seen" and (not cur.get(edge) or val < cur[edge]):
                cur[edge] = val
            if edge == "last_seen" and (not cur.get(edge) or val > cur[edge]):
                cur[edge] = val


def _merge_privilege_into_map(by_key: dict[tuple, dict], items: Iterable[Any]) -> None:
    for obs in items:
        if not isinstance(obs, dict) or not obs.get("name"):
            continue
        source = str(obs.get("source") or "4672")
        key = (str(obs["name"]).lower(), source.lower())
        cur = by_key.get(key)
        if cur is None:
            by_key[key] = {
                "name": obs["name"],
                "first_seen": obs.get("first_seen"),
                "last_seen": obs.get("last_seen"),
                "logon_id": obs.get("logon_id"),
                "source": source,
            }
            continue
        first_seen = obs.get("first_seen")
        if first_seen and (not cur.get("first_seen") or first_seen < cur["first_seen"]):
            cur["first_seen"] = first_seen
        last_seen = obs.get("last_seen")
        logon_id = obs.get("logon_id")
        if last_seen and (not cur.get("last_seen") or last_seen >= cur["last_seen"]):
            cur["last_seen"] = last_seen
            if logon_id:
                cur["logon_id"] = logon_id
        elif logon_id and not cur.get("logon_id"):
            cur["logon_id"] = logon_id


def _merge_rdp_into_map(by_key: dict[tuple, dict], items: Iterable[Any]) -> None:
    for obs in items:
        if not isinstance(obs, dict) or not obs.get("host"):
            continue
        key = (
            str(obs["host"]).lower(),
            str(obs.get("system_name") or "").lower(),
            str(obs.get("source") or "registry_tsc"),
        )
        cur = by_key.get(key)
        if cur is None:
            by_key[key] = {
                "host": obs["host"],
                "username_hint": obs.get("username_hint"),
                "cert_hash": obs.get("cert_hash"),
                "mru_index": obs.get("mru_index"),
                "last_write": obs.get("last_write"),
                "system_name": obs.get("system_name"),
                "source": obs.get("source") or "registry_tsc",
            }
            continue
        for field in ("username_hint", "cert_hash", "mru_index", "last_write"):
            if obs.get(field) is not None and cur.get(field) is None:
                cur[field] = obs[field]
        lw = obs.get("last_write")
        if lw and (not cur.get("last_write") or lw > cur["last_write"]):
            cur["last_write"] = lw
            if obs.get("username_hint"):
                cur["username_hint"] = obs["username_hint"]


def _ensure_accumulator(target: dict[str, Any]) -> None:
    if "_groups_map" in target:
        return
    for key in ("username_variants", "system_names", "artifact_sources", "profile_paths"):
        cur_list = list(dict.fromkeys(target.get(key) or []))
        target[key] = cur_list
        target[f"_seen_{key}"] = set(cur_list)
    groups_map: dict[tuple, dict] = {}
    _merge_group_into_map(groups_map, target.get("observed_groups") or ())
    target["_groups_map"] = groups_map
    privs_map: dict[tuple, dict] = {}
    _merge_privilege_into_map(privs_map, target.get("observed_privileges") or ())
    target["_privs_map"] = privs_map
    rdp_map: dict[tuple, dict] = {}
    _merge_rdp_into_map(rdp_map, target.get("rdp_destinations") or ())
    target["_rdp_map"] = rdp_map


def _merge_into_accumulator(target: dict[str, Any], src: dict[str, Any]) -> None:
    """Merge src observation fields into target accumulator in O(len(src)) time."""
    _ensure_accumulator(target)
    if is_valid_identity_sid(src.get("sid")) and not is_valid_identity_sid(target.get("sid")):
        target["sid"] = src["sid"].strip()

    if src.get("display_name") and (
        not target.get("display_name")
        or ("\\" not in target["display_name"] and "\\" in src["display_name"])
    ):
        target["display_name"] = src["display_name"]

    for key in ("username_variants", "system_names", "artifact_sources", "profile_paths"):
        _append_unique_seen(target[key], target[f"_seen_{key}"], src.get(key) or ())

    if src.get("first_seen") is not None and (
        target.get("first_seen") is None or src["first_seen"] < target["first_seen"]
    ):
        target["first_seen"] = src["first_seen"]
    if src.get("last_seen") is not None and (
        target.get("last_seen") is None or src["last_seen"] > target["last_seen"]
    ):
        target["last_seen"] = src["last_seen"]

    src_groups = (
        src["_groups_map"].values() if "_groups_map" in src else (src.get("observed_groups") or ())
    )
    src_privs = (
        src["_privs_map"].values()
        if "_privs_map" in src
        else (src.get("observed_privileges") or ())
    )
    src_rdp = src["_rdp_map"].values() if "_rdp_map" in src else (src.get("rdp_destinations") or ())
    _merge_group_into_map(target["_groups_map"], src_groups)
    _merge_privilege_into_map(target["_privs_map"], src_privs)
    _merge_rdp_into_map(target["_rdp_map"], src_rdp)


def _finalize_accumulator(cand: dict[str, Any]) -> None:
    if "_groups_map" in cand:
        cand["observed_groups"] = list(cand.pop("_groups_map").values())
    if "_privs_map" in cand:
        cand["observed_privileges"] = list(cand.pop("_privs_map").values())
    if "_rdp_map" in cand:
        cand["rdp_destinations"] = list(cand.pop("_rdp_map").values())
    for key in ("username_variants", "system_names", "artifact_sources", "profile_paths"):
        cand.pop(f"_seen_{key}", None)


def _merge_group_observations(existing: list, incoming: list) -> list:
    by_key: dict[tuple, dict] = {}
    _merge_group_into_map(by_key, existing)
    _merge_group_into_map(by_key, incoming)
    return list(by_key.values())


def _merge_privilege_observations(existing: list, incoming: list) -> list:
    by_key: dict[tuple, dict] = {}
    _merge_privilege_into_map(by_key, existing)
    _merge_privilege_into_map(by_key, incoming)
    return list(by_key.values())


def _merge_rdp_observations(existing: list, incoming: list) -> list:
    by_key: dict[tuple, dict] = {}
    _merge_rdp_into_map(by_key, existing)
    _merge_rdp_into_map(by_key, incoming)
    return list(by_key.values())


def derive_account_type(
    display_name: str,
    *,
    is_machine: bool,
    artifact_sources: list[str] | None = None,
) -> str:
    """Derive account_type from display name and provenance."""
    name = (display_name or "").strip()
    if is_machine or name.endswith("$"):
        return "machine"
    if "\\" in name:
        return "domain"
    sources = set(artifact_sources or [])
    registry_identity_sources = {
        "registry_sam",
        "registry_profilelist",
        "registry_ntuser",
        "registry_tsc",
    }
    if sources and sources <= registry_identity_sources:
        return "local"
    return "unknown"


def has_high_privilege(observed_privileges: list | None) -> bool:
    """True when any allowlisted sensitive Se* privilege was observed."""
    for obs in observed_privileges or []:
        if isinstance(obs, dict) and obs.get("name") in HIGH_PRIVILEGE_ALLOWLIST:
            return True
        if isinstance(obs, str) and obs in HIGH_PRIVILEGE_ALLOWLIST:
            return True
    return False


_IGNORED_ACCOUNT_DOMAINS = frozenset(
    {
        "",
        "-",
        "nt authority",
        "builtin",
        "window manager",
        "font driver host",
        "iis apppool",
        "workgroup",
    }
)

BUILTIN_GROUP_NAMES = frozenset(
    {
        "administrators",
        "users",
        "guests",
        "remote desktop users",
        "backup operators",
        "power users",
        "network configuration operators",
        "performance log users",
        "performance monitor users",
        "event log readers",
        "distributed com users",
        "cryptographic operators",
        "hyper-v administrators",
        "iis_iusrs",
        "print operators",
        "replicator",
        "remote management users",
        "access control assistance operators",
        "system managed accounts group",
        "device owners",
        "everyone",
        "authenticated users",
        "domain admins",
        "domain users",
        "enterprise admins",
        "schema admins",
    }
)


def _qualify_display_name_with_domain(
    display: str,
    domains: list[str],
    system_names: list[str],
) -> str:
    """Prefix bare usernames with DOMAIN\\ when ES actor.user.domain identifies one domain."""
    canonical = normalize_username_canonical(display)
    if not canonical or "\\" in canonical or canonical.endswith("$"):
        return canonical
    host_shorts: set[str] = set()
    for sys_name in system_names:
        cleaned = re.sub(r"^\d{14}-", "", str(sys_name or "").strip())
        short = cleaned.split(".", 1)[0].strip().lower()
        if short:
            host_shorts.add(short)
    clean_domains: list[str] = []
    seen: set[str] = set()
    for dom in domains:
        d = str(dom or "").strip()
        d_low = d.lower()
        if not d or d_low in _IGNORED_ACCOUNT_DOMAINS or d_low in host_shorts or d_low in seen:
            continue
        seen.add(d_low)
        clean_domains.append(d)
    if len(clean_domains) == 1:
        return normalize_username_canonical(f"{clean_domains[0]}\\{canonical}")
    return canonical


def _bucket_ts(bucket: dict, key: str) -> datetime | None:
    if key == "min_ts" and isinstance(bucket.get("valid_min_ts"), dict):
        node = bucket["valid_min_ts"].get("min_ts") or {}
        dt = _parse_timestamp(node.get("value_as_string") or node.get("value"))
        if _is_valid_evidence_ts(dt):
            return dt
    node = bucket.get(key) or {}
    dt = _parse_timestamp(node.get("value_as_string") or node.get("value"))
    if key == "min_ts" and not _is_valid_evidence_ts(dt):
        return None
    return dt


def _terms_keys(bucket: dict, agg_name: str) -> list[str]:
    return [
        x["key"]
        for x in (bucket.get(agg_name) or {}).get("buckets") or []
        if x.get("key") is not None
    ]


def aggregate_users_for_case(es: Elasticsearch, case_name: str) -> list[dict[str, Any]]:
    """
    Backward-compatible aggregation returning username-shaped rows
    (used by older callers / tests). Prefer aggregate_identity_candidates.
    """
    candidates, _aggregation_complete = aggregate_identity_candidates(es, case_name)
    rows = []
    for c in candidates:
        rows.append(
            {
                "username": c["display_name"],
                "username_variants": c.get("username_variants") or [c["display_name"]],
                "first_seen": c.get("first_seen"),
                "last_seen": c.get("last_seen"),
                "system_names": c.get("system_names") or [],
                "artifact_sources": c.get("artifact_sources") or [],
            }
        )
    return rows


def aggregate_identity_candidates(
    es: Elasticsearch, case_name: str
) -> tuple[list[dict[str, Any]], bool]:
    """
    Collect identity candidates from user-bearing indices + registry identity docs,
    then merge SID-first (REQ-ID-013).

    Returns (candidates, aggregation_complete). When aggregation_complete is False,
    optional ES sources failed and callers must not prune identities missing from
    the partial snapshot.
    """
    raw = []
    raw.extend(_aggregate_from_user_bearing_indices(es, case_name))
    aggregation_complete = True
    try:
        raw.extend(_aggregate_from_registry(es, case_name))
    except Exception as exc:
        logger.warning("Registry identity query failed: %s", exc)
        aggregation_complete = False
    try:
        raw.extend(_aggregate_evtx_group_privilege_observations(es, case_name))
    except Exception as exc:
        logger.warning("EVTX group/privilege query failed: %s", exc)
        aggregation_complete = False
    return merge_identity_candidates(raw), aggregation_complete


def _composite_buckets(
    es: Elasticsearch,
    *,
    index: str,
    case_name: str,
    agg_name: str,
    field: str,
    sub_aggs: dict[str, Any],
) -> list[dict[str, Any]]:
    """Walk one keyword composite aggregation. Never falls back to a text field."""
    after = None
    collected: list[dict[str, Any]] = []
    while True:
        composite: dict[str, Any] = {
            "size": IDENTITY_COMPOSITE_PAGE,
            "sources": [{agg_name: {"terms": {"field": field}}}],
        }
        if after:
            composite["after"] = after
        body = {
            "size": 0,
            "query": {"term": {"case_name": case_name}},
            "aggs": {agg_name: {"composite": composite, "aggs": sub_aggs}},
        }
        try:
            resp = es.search(index=index, body=body, ignore_unavailable=True, allow_no_indices=True)
        except Exception as exc:
            logger.warning("Identity composite aggregation failed field=%s: %s", field, exc)
            break
        agg = (resp.get("aggregations") or {}).get(agg_name) or {}
        page = agg.get("buckets") or []
        for bucket in page:
            key = bucket.get("key")
            if isinstance(key, dict):
                bucket = dict(bucket)
                bucket["key"] = key.get(agg_name)
            collected.append(bucket)
        after = agg.get("after_key")
        if not after or len(page) < IDENTITY_COMPOSITE_PAGE:
            break
    return collected


def _iter_search_after_sources(
    es: Elasticsearch,
    *,
    index: str,
    query: dict[str, Any],
    source: Any,
    page_size: int,
) -> Iterator[dict[str, Any]]:
    """Stream a search page-by-page with PIT + _shard_doc search_after."""
    pit_id: str | None = None
    if hasattr(es, "open_point_in_time"):
        try:
            pit_resp = es.open_point_in_time(index=index, keep_alive="2m", ignore_unavailable=True)
            if isinstance(pit_resp, dict) and isinstance(pit_resp.get("id"), str):
                pit_id = pit_resp["id"]
        except Exception as exc:
            if getattr(exc, "status_code", None) == 404 or "index_not_found_exception" in str(exc):
                return
            raise

    search_after = None
    try:
        while True:
            body: dict[str, Any] = {
                "size": page_size,
                "query": query,
                "_source": source,
                "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}],
            }
            if pit_id is not None:
                body["pit"] = {"id": pit_id, "keep_alive": "2m"}
            if search_after is not None:
                body["search_after"] = search_after
            if pit_id is not None:
                resp = es.search(body=body)
            else:
                resp = es.search(
                    index=index, body=body, ignore_unavailable=True, allow_no_indices=True
                )
            if isinstance(resp, dict) and isinstance(resp.get("pit_id"), str):
                pit_id = resp["pit_id"]
            hits = (resp.get("hits") or {}).get("hits") or []
            if not hits:
                break
            for hit in hits:
                yield hit.get("_source") or {}
            if len(hits) < page_size:
                break
            search_after = hits[-1].get("sort")
            if not search_after:
                break
    finally:
        if pit_id is not None and hasattr(es, "close_point_in_time"):
            try:
                es.close_point_in_time(body={"id": pit_id})
            except Exception:
                pass


def _search_after_sources(
    es: Elasticsearch,
    *,
    index: str,
    query: dict[str, Any],
    source: Any,
    page_size: int,
) -> list[dict[str, Any]]:
    """Page a search with PIT + _shard_doc search_after (avoids _id fielddata)."""
    return list(
        _iter_search_after_sources(
            es,
            index=index,
            query=query,
            source=source,
            page_size=page_size,
        )
    )


def _aggregate_from_user_bearing_indices(es: Elasticsearch, case_name: str) -> list[dict[str, Any]]:
    """SID and name composite pages over USER_BEARING_INDICES."""
    index_str = ",".join(USER_BEARING_INDICES)
    # evtx-v2 maps actor.user.uid and actor.user.domain directly as keyword (no .keyword subfield).
    sid_field = "actor.user.uid"
    domain_field = "actor.user.domain"
    name_field = "actor.user.name.keyword"
    metric_aggs = {
        "valid_min_ts": {
            "filter": {"range": {"@timestamp": {"gt": "1970-01-02T00:00:00Z"}}},
            "aggs": {"min_ts": {"min": {"field": "@timestamp"}}},
        },
        "max_ts": {"max": {"field": "@timestamp"}},
        "systems": {"terms": {"field": "system_name", "size": 50}},
        "sources": {"terms": {"field": "_index", "size": 20}},
    }
    sid_buckets = _composite_buckets(
        es,
        index="evtx",
        case_name=case_name,
        agg_name="sid",
        field=sid_field,
        sub_aggs={
            "names": {"terms": {"field": name_field, "size": 20}},
            "domains": {"terms": {"field": domain_field, "size": 10}},
            **metric_aggs,
        },
    )
    name_buckets = _composite_buckets(
        es,
        index=index_str,
        case_name=case_name,
        agg_name="name",
        field=name_field,
        sub_aggs={
            "sids": {"terms": {"field": sid_field, "size": 20}},
            "domains": {"terms": {"field": domain_field, "size": 10}},
            **metric_aggs,
        },
    )
    rows: list[dict[str, Any]] = []

    for b in sid_buckets:
        sid = str(b.get("key") or "").strip()
        if not is_valid_identity_sid(sid):
            continue
        is_builtin_group_sid = sid.upper().startswith("S-1-5-32-")
        raw_names = [str(x) for x in _terms_keys(b, "names") if is_likely_username(str(x))]
        if not is_builtin_group_sid:
            names = [n for n in raw_names if _short_username(n) not in BUILTIN_GROUP_NAMES]
        else:
            names = raw_names
        display = names[0] if names else sid
        if display == sid or not is_likely_username(display):
            # Prefer a usable display name; skip SID-only name pollution
            usable = [n for n in names if is_likely_username(n)]
            display = usable[0] if usable else ""
        if not display:
            continue
        if not is_builtin_group_sid:
            display_short = _short_username(display)
            names = [n for n in names if _short_username(n) == display_short]
        sys_names = _terms_keys(b, "systems")
        domains = _terms_keys(b, "domains")
        qualified = _qualify_display_name_with_domain(display, domains, sys_names)
        variants = list(dict.fromkeys(([qualified] if qualified else []) + (names or [display])))
        rows.append(
            _empty_candidate(
                sid=sid,
                display_name=qualified,
                username_variants=variants,
                first_seen=_bucket_ts(b, "min_ts"),
                last_seen=_bucket_ts(b, "max_ts"),
                system_names=sys_names,
                artifact_sources=list(set(_terms_keys(b, "sources"))),
            )
        )

    names_already_with_sid: set[str] = set()
    for r in rows:
        for v in r.get("username_variants") or []:
            names_already_with_sid.add(normalize_username_canonical(v))
        names_already_with_sid.add(normalize_username_canonical(r["display_name"]))

    for b in name_buckets:
        username = str(b.get("key") or "").strip()
        if not username or not is_likely_username(username):
            continue
        sids = [str(x) for x in _terms_keys(b, "sids") if is_valid_identity_sid(str(x))]
        sys_names = _terms_keys(b, "systems")
        domains = _terms_keys(b, "domains")
        canonical = normalize_username_canonical(username)
        qualified = _qualify_display_name_with_domain(canonical, domains, sys_names)
        variants = list(dict.fromkeys(([qualified] if qualified else []) + [username]))
        # Prefer SID path when this name already has a valid SID bucket
        if sids and (canonical in names_already_with_sid or qualified in names_already_with_sid):
            continue
        if sids and len(sids) == 1:
            # Attach to that SID rather than creating a name-only row
            rows.append(
                _empty_candidate(
                    sid=sids[0],
                    display_name=qualified,
                    username_variants=variants,
                    first_seen=_bucket_ts(b, "min_ts"),
                    last_seen=_bucket_ts(b, "max_ts"),
                    system_names=sys_names,
                    artifact_sources=list(set(_terms_keys(b, "sources"))),
                )
            )
            continue
        if sids:
            # Ambiguous SID set — still create name row without sid
            pass
        rows.append(
            _empty_candidate(
                sid=None,
                display_name=qualified,
                username_variants=variants,
                first_seen=_bucket_ts(b, "min_ts"),
                last_seen=_bucket_ts(b, "max_ts"),
                system_names=sys_names,
                artifact_sources=list(set(_terms_keys(b, "sources"))),
            )
        )
    return rows


def _aggregate_from_registry(es: Elasticsearch, case_name: str) -> list[dict[str, Any]]:
    """Pull profilelist / sam_user / sam_group / tsc_destination docs."""
    hits = _search_after_sources(
        es,
        index=REGISTRY_INDEX,
        query={
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {"terms": {"identity_doc_type": list(IDENTITY_REGISTRY_DOC_TYPES)}},
                ]
            }
        },
        source=True,
        page_size=IDENTITY_REGISTRY_PAGE,
    )
    rows: list[dict[str, Any]] = []
    # Map (system, username_lower) -> sid from profilelist for TSC attach
    profile_sid_by_system_user: dict[tuple[str, str], str] = {}

    for doc in hits:
        doc_type = doc.get("identity_doc_type")
        system_name = doc.get("system_name") or ""
        ts = _parse_timestamp(doc.get("@timestamp") or doc.get("last_write"))

        if doc_type == "profilelist":
            sid = doc.get("sid")
            if not is_valid_identity_sid(sid):
                continue
            username = doc.get("username") or ""
            path = doc.get("profile_image_path") or ""
            display = normalize_username_canonical(username) if username else ""
            if not display and path:
                display = normalize_username_canonical(path.split("\\")[-1].split("/")[-1])
            if not display or not is_likely_username(display):
                continue
            if system_name and username:
                profile_sid_by_system_user[(system_name.lower(), username.lower())] = sid.strip()
            rows.append(
                _empty_candidate(
                    sid=sid.strip(),
                    display_name=display,
                    username_variants=[username] if username else [display],
                    first_seen=ts,
                    last_seen=ts,
                    system_names=[system_name] if system_name else [],
                    artifact_sources=["registry_profilelist"],
                    profile_paths=[path] if path else [],
                )
            )

        elif doc_type == "sam_user":
            sid = doc.get("sid") if is_valid_identity_sid(doc.get("sid")) else None
            username = (doc.get("username") or "").strip()
            if not username or not is_likely_username(username):
                continue
            display = normalize_username_canonical(username)
            rows.append(
                _empty_candidate(
                    sid=sid.strip() if sid else None,
                    display_name=display,
                    username_variants=[username],
                    first_seen=ts,
                    last_seen=ts,
                    system_names=[system_name] if system_name else [],
                    artifact_sources=["registry_sam"],
                )
            )

        elif doc_type == "sam_group":
            group_name = doc.get("group_name") or ""
            group_sid = doc.get("sid") if is_valid_identity_sid(doc.get("sid")) else None
            member_sids = doc.get("member_sids") or []
            member_names = doc.get("member_names") or []
            group_obs = {
                "name": group_name,
                "sid": group_sid,
                "first_seen": _iso(ts),
                "last_seen": _iso(ts),
                "source": "sam",
            }
            for msid in member_sids:
                if not is_valid_identity_sid(msid):
                    continue
                rows.append(
                    _empty_candidate(
                        sid=msid.strip(),
                        display_name="",  # will merge into existing SID identity
                        username_variants=[],
                        first_seen=ts,
                        last_seen=ts,
                        system_names=[system_name] if system_name else [],
                        artifact_sources=["registry_sam"],
                        observed_groups=[group_obs],
                    )
                )
            for mname in member_names:
                if not mname or not is_likely_username(str(mname)):
                    continue
                rows.append(
                    _empty_candidate(
                        sid=None,
                        display_name=normalize_username_canonical(str(mname)),
                        username_variants=[str(mname)],
                        first_seen=ts,
                        last_seen=ts,
                        system_names=[system_name] if system_name else [],
                        artifact_sources=["registry_sam"],
                        observed_groups=[group_obs],
                    )
                )

        elif doc_type == "tsc_destination":
            host = doc.get("host")
            if not host:
                continue
            hint = doc.get("username_hint")
            rdp_obs = {
                "host": host,
                "username_hint": hint,
                "cert_hash": doc.get("cert_hash"),
                "mru_index": doc.get("mru_index"),
                "last_write": doc.get("last_write") or _iso(ts),
                "system_name": system_name or None,
                "source": "registry_tsc",
            }
            # Own via ProfileList SID on this system when profile username is known
            owner_sid = doc.get("sid") or doc.get("owner_sid")
            owner_user = doc.get("username") or doc.get("profile_username")
            if not is_valid_identity_sid(owner_sid) and owner_user and system_name:
                owner_sid = profile_sid_by_system_user.get(
                    (system_name.lower(), str(owner_user).lower())
                )
            if not is_valid_identity_sid(owner_sid) and hint and system_name:
                # Hint is often DOMAIN\user — try short name key against profile map
                short = str(hint).split("\\")[-1].lower()
                owner_sid = profile_sid_by_system_user.get((system_name.lower(), short))

            variants = []
            display = ""
            if hint and is_likely_username(str(hint)):
                display = normalize_username_canonical(str(hint))
                variants.append(str(hint))
            if owner_user and is_likely_username(str(owner_user)):
                if not display:
                    display = normalize_username_canonical(str(owner_user))
                variants.append(str(owner_user))

            rows.append(
                _empty_candidate(
                    sid=owner_sid.strip() if is_valid_identity_sid(owner_sid) else None,
                    display_name=display,
                    username_variants=variants,
                    first_seen=ts,
                    last_seen=ts,
                    system_names=[system_name] if system_name else [],
                    artifact_sources=["registry_tsc"],
                    rdp_destinations=[rdp_obs],
                )
            )

    # Second pass: attach TSC to profile SIDs gathered in this batch
    # (if profilelist docs appeared after tsc in hit order)
    if profile_sid_by_system_user:
        for r in rows:
            if r.get("sid") or not r.get("rdp_destinations"):
                continue
            for dest in r["rdp_destinations"]:
                sys_n = (dest.get("system_name") or "").lower()
                hint = dest.get("username_hint") or ""
                short = hint.split("\\")[-1].lower() if hint else ""
                for variant in r.get("username_variants") or []:
                    key = (sys_n, str(variant).split("\\")[-1].lower())
                    if key in profile_sid_by_system_user:
                        r["sid"] = profile_sid_by_system_user[key]
                        break
                if not r.get("sid") and short and (sys_n, short) in profile_sid_by_system_user:
                    r["sid"] = profile_sid_by_system_user[(sys_n, short)]
                if r.get("sid"):
                    break

    return rows


def _aggregate_evtx_group_privilege_observations(
    es: Elasticsearch, case_name: str
) -> list[dict[str, Any]]:
    """Collect 4627 groups and 4672 privileges from EVTX docs, pre-aggregated per identity."""
    accumulators: dict[tuple[str, str], dict[str, Any]] = {}
    sources = _iter_search_after_sources(
        es,
        index="evtx",
        query={
            "bool": {
                "must": [{"term": {"case_name": case_name}}],
                "should": [
                    {"exists": {"field": "unmapped.group_names"}},
                    {"exists": {"field": "unmapped.privilege_names"}},
                ],
                "minimum_should_match": 1,
            }
        },
        source=[
            "actor.user.uid",
            "actor.user.name",
            "system_name",
            "@timestamp",
            "unmapped.group_names",
            "unmapped.group_sids",
            "unmapped.privilege_names",
            "unmapped.logon_id",
            "metadata.event_code",
        ],
        page_size=IDENTITY_GROUP_PAGE,
    )

    for src in sources:
        actor = (src.get("actor") or {}).get("user") or {}
        sid = actor.get("uid")
        name = actor.get("name") or ""
        if is_valid_identity_sid(sid):
            sid = sid.strip()
        else:
            sid = None
        if not sid and (not name or not is_likely_username(name)):
            continue
        ts = _parse_timestamp(src.get("@timestamp"))
        ts_iso = _iso(ts)
        unmapped = src.get("unmapped") or {}
        groups = []
        group_names = unmapped.get("group_names") or []
        group_sids = unmapped.get("group_sids") or []
        for i, gname in enumerate(group_names):
            if not gname:
                continue
            gsid = (
                group_sids[i]
                if i < len(group_sids) and is_valid_identity_sid(group_sids[i])
                else None
            )
            # Also pair leftover SIDs without names
            groups.append(
                {
                    "name": gname,
                    "sid": gsid,
                    "first_seen": ts_iso,
                    "last_seen": ts_iso,
                    "source": "logon",
                }
            )
        # SID-only group entries without names
        if not group_names and group_sids:
            for gsid in group_sids:
                if not is_valid_identity_sid(gsid):
                    continue
                groups.append(
                    {
                        "name": gsid,
                        "sid": gsid,
                        "first_seen": ts_iso,
                        "last_seen": ts_iso,
                        "source": "logon",
                    }
                )

        privs = []
        logon_id = unmapped.get("logon_id")
        for pname in unmapped.get("privilege_names") or []:
            if not pname:
                continue
            privs.append(
                {
                    "name": pname,
                    "first_seen": ts_iso,
                    "last_seen": ts_iso,
                    "logon_id": logon_id,
                    "source": "4672",
                }
            )

        if not groups and not privs:
            continue
        display = normalize_username_canonical(name) if name and is_likely_username(name) else ""
        key = ("sid", sid.upper()) if sid else ("name", display)
        acc = accumulators.get(key)
        if acc is None:
            acc = {
                "sid": sid,
                "display_name": display,
                "username_variants": {},
                "first_seen": ts,
                "last_seen": ts,
                "system_names": {},
                "groups_map": {},
                "privs_map": {},
            }
            accumulators[key] = acc
        else:
            if display and (
                not acc["display_name"] or ("\\" not in acc["display_name"] and "\\" in display)
            ):
                acc["display_name"] = display
            if ts is not None:
                if acc["first_seen"] is None or ts < acc["first_seen"]:
                    acc["first_seen"] = ts
                if acc["last_seen"] is None or ts > acc["last_seen"]:
                    acc["last_seen"] = ts
        if name and is_likely_username(name):
            acc["username_variants"][name] = None
        if src.get("system_name"):
            acc["system_names"][src["system_name"]] = None
        if groups:
            _merge_group_into_map(acc["groups_map"], groups)
        if privs:
            _merge_privilege_into_map(acc["privs_map"], privs)

    return [
        _empty_candidate(
            sid=acc["sid"],
            display_name=acc["display_name"],
            username_variants=list(acc["username_variants"]),
            first_seen=acc["first_seen"],
            last_seen=acc["last_seen"],
            system_names=list(acc["system_names"]),
            artifact_sources=["evtx"],
            observed_groups=list(acc["groups_map"].values()),
            observed_privileges=list(acc["privs_map"].values()),
        )
        for acc in accumulators.values()
    ]


def merge_identity_candidates(raw_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    SID-first merge (REQ-ID-013):
    1) exact SID within org
    2) unambiguous DOMAIN\\user (same-system for short-name→domain attach)
    3) else keep separate — no aggressive short-name cross-host merge
    """
    by_sid: dict[str, dict[str, Any]] = {}
    no_sid: list[dict[str, Any]] = []

    for r in raw_rows:
        sid = r.get("sid")
        if is_valid_identity_sid(sid):
            key = sid.strip().upper()
            if key not in by_sid:
                by_sid[key] = _empty_candidate(
                    sid=sid.strip(),
                    display_name=r.get("display_name") or "",
                )
            _merge_into_accumulator(by_sid[key], r)
        else:
            no_sid.append(r)

    # Merge name-only rows into SID identities when name matches unambiguously
    remaining: list[dict[str, Any]] = []
    for r in no_sid:
        display = (r.get("display_name") or "").strip()
        if not display:
            # Observation-only (e.g. SAM group by SID already handled); skip empty shells
            if (
                r.get("observed_groups")
                or r.get("observed_privileges")
                or r.get("rdp_destinations")
            ):
                remaining.append(r)
            continue
        matched_sid_key = _unambiguous_sid_match_for_name_row(
            display,
            _candidate_systems(r),
            by_sid,
        )
        if matched_sid_key:
            _merge_into_accumulator(by_sid[matched_sid_key], r)
        else:
            remaining.append(r)

    # Group remaining by canonical display_name, then apply short-name rules
    by_name: dict[str, dict[str, Any]] = {}
    for r in remaining:
        display = (r.get("display_name") or "").strip()
        if not display:
            # Try attach RDP/groups via systems later — stash under synthetic keys
            if r.get("rdp_destinations") or r.get("observed_groups"):
                # Keep as orphan keyed by host+system
                orphan_key = f"__orphan__{id(r)}"
                by_name[orphan_key] = _empty_candidate(display_name="")
                _merge_into_accumulator(by_name[orphan_key], r)
            continue
        canonical = normalize_username_canonical(display)
        if canonical not in by_name:
            by_name[canonical] = _empty_candidate(display_name=canonical)
        _merge_into_accumulator(by_name[canonical], r)
        if not by_name[canonical].get("display_name"):
            by_name[canonical]["display_name"] = canonical

    # Short-name → DOMAIN\\user merge only when systems overlap (no aggressive cross-host)
    user_only = [
        k for k in list(by_name.keys()) if "\\" not in k and not k.startswith("__orphan__")
    ]
    for user_only_key in user_only:
        if user_only_key.lower() in WELL_KNOWN_LOCAL_OR_AMBIGUOUS:
            continue
        src = by_name[user_only_key]
        src_systems = {s.lower() for s in (src.get("system_names") or []) if s}
        domain_keys = []
        for k, cand in by_name.items():
            if "\\" not in k:
                continue
            if k.split("\\", 1)[1].lower() != user_only_key.lower():
                continue
            cand_systems = {s.lower() for s in (cand.get("system_names") or []) if s}
            if src_systems and cand_systems and src_systems.isdisjoint(cand_systems):
                continue  # no shared host — keep separate
            if not src_systems or not cand_systems or src_systems & cand_systems:
                domain_keys.append(k)
        if len(domain_keys) != 1:
            continue
        _merge_into_accumulator(by_name[domain_keys[0]], src)
        del by_name[user_only_key]

    # Final pass: attach remaining name rows (e.g. MACHINE\\user) into SID identities
    # when short username + system overlap is unique.
    for name_key in list(by_name.keys()):
        if name_key.startswith("__orphan__"):
            continue
        cand = by_name[name_key]
        display = (cand.get("display_name") or name_key or "").strip()
        if not display:
            continue
        matched_sid_key = _unambiguous_sid_match_for_name_row(
            display,
            _candidate_systems(cand),
            by_sid,
        )
        if matched_sid_key:
            _merge_into_accumulator(by_sid[matched_sid_key], cand)
            del by_name[name_key]

    # Drop orphan shells without display_name and without attachable SID
    result = []
    for cand in list(by_sid.values()) + list(by_name.values()):
        _finalize_accumulator(cand)
        if not cand.get("display_name") and not is_valid_identity_sid(cand.get("sid")):
            continue
        if not cand.get("display_name") and is_valid_identity_sid(cand.get("sid")):
            # SID-only from SAM group membership — keep if we have observations
            if not (
                cand.get("observed_groups")
                or cand.get("observed_privileges")
                or cand.get("rdp_destinations")
                or cand.get("profile_paths")
            ):
                continue
            cand["display_name"] = cand["sid"]
        # Never store SID string as display when we somehow got one as name alone
        if cand.get("display_name") and _SID_PATTERN.match(cand["display_name"]):
            if (
                is_valid_identity_sid(cand.get("sid"))
                and cand["display_name"].upper() == cand["sid"].upper()
            ):
                pass  # temporary; prefer real name if present in variants
                usable = [
                    v
                    for v in (cand.get("username_variants") or [])
                    if is_likely_username(v) and not _SID_PATTERN.match(v)
                ]
                if usable:
                    cand["display_name"] = normalize_username_canonical(usable[0])
                else:
                    continue  # refuse SID-as-display-only identity
            else:
                continue
        cand["username_variants"] = list(dict.fromkeys(cand.get("username_variants") or []))
        if cand["display_name"] and cand["display_name"] not in cand["username_variants"]:
            cand["username_variants"].insert(0, cand["display_name"])
        result.append(cand)
    return result


_IDENTITY_SYNC_UPDATE_FIELDS = [
    "sid",
    "display_name",
    "first_seen",
    "last_seen",
    "system_names",
    "artifact_sources",
    "username_variants",
    "profile_paths",
    "observed_groups",
    "observed_privileges",
    "rdp_destinations",
    "is_machine_account",
    "account_type",
]


def sync_organization_identities(org: "Organization") -> dict[str, int]:
    """
    Sync OrganizationIdentity rows for an organization from ES (+ registry enrichment).
    Runs ES reads outside any DB transaction/lock, then batch-upserts inside atomic().
    Returns {"synced_count": N, "created": C, "updated": U}.
    """
    from .models import Organization, OrganizationIdentity

    case_name_for_es = get_case_name_for_es(org)
    es = get_es_client()
    rows, aggregation_complete = aggregate_identity_candidates(es, case_name_for_es)

    to_create: list[OrganizationIdentity] = []
    to_update: dict[int, OrganizationIdentity] = {}
    keep_ids: set[int] = set()

    with transaction.atomic():
        org = Organization.objects.select_for_update().get(pk=org.pk)
        existing_rows = list(OrganizationIdentity.objects.filter(organization=org))

        # Prefer stable upsert: by SID first, else by display_name
        existing_by_sid: dict[str, Any] = {(i.sid or "").upper(): i for i in existing_rows if i.sid}
        existing_by_name: dict[str, Any] = {i.display_name: i for i in existing_rows}

        for r in rows:
            display = normalize_username_canonical((r.get("display_name") or "").strip())
            if not display:
                continue
            sid = r.get("sid") if is_valid_identity_sid(r.get("sid")) else None
            is_machine = display.endswith("$")
            account_type = derive_account_type(
                display, is_machine=is_machine, artifact_sources=r.get("artifact_sources") or []
            )
            defaults = {
                "sid": sid,
                "display_name": display,
                "first_seen": r.get("first_seen"),
                "last_seen": r.get("last_seen"),
                "system_names": r.get("system_names") or [],
                "artifact_sources": r.get("artifact_sources") or [],
                "username_variants": r.get("username_variants") or [display],
                "profile_paths": r.get("profile_paths") or [],
                "observed_groups": r.get("observed_groups") or [],
                "observed_privileges": r.get("observed_privileges") or [],
                "rdp_destinations": r.get("rdp_destinations") or [],
                "is_machine_account": is_machine,
                "account_type": account_type,
            }

            identity = None
            if sid and sid.upper() in existing_by_sid:
                identity = existing_by_sid[sid.upper()]
            elif display in existing_by_name:
                identity = existing_by_name[display]
            elif "\\" in display:
                short_name = display.split("\\", 1)[1]
                bare_match = existing_by_name.get(short_name)
                if bare_match is not None and not bare_match.sid:
                    bare_systems = {s.lower() for s in (bare_match.system_names or []) if s}
                    row_systems = {s.lower() for s in (defaults["system_names"] or []) if s}
                    if not bare_systems or not row_systems or (bare_systems & row_systems):
                        identity = bare_match
            if identity is not None and sid and not identity.sid:
                # Conflict if another row already owns SID
                owner = existing_by_sid.get(sid.upper())
                if owner is not None and owner is not identity:
                    identity = owner
                    # Merge display into SID row
                    defaults["display_name"] = identity.display_name or display
                    defaults["username_variants"] = list(
                        dict.fromkeys(
                            (identity.username_variants or [])
                            + (defaults["username_variants"] or [])
                            + [display]
                        )
                    )

            if identity is None:
                identity = OrganizationIdentity(organization=org, **defaults)
                to_create.append(identity)
                if sid:
                    existing_by_sid[sid.upper()] = identity
                existing_by_name[identity.display_name] = identity
            else:
                # Merge variants/paths/observations with existing stored values
                effective_sid = sid or identity.sid
                effective_display = (
                    display
                    if display
                    and (
                        not identity.display_name
                        or ("\\" not in identity.display_name and "\\" in display)
                    )
                    else identity.display_name
                )
                merged_variants = list(
                    dict.fromkeys(
                        (identity.username_variants or []) + (defaults["username_variants"] or [])
                    )
                )
                if effective_sid and not effective_sid.upper().startswith("S-1-5-32-"):
                    target_short = _short_username(effective_display)
                    merged_variants = [
                        v
                        for v in merged_variants
                        if _short_username(v) not in BUILTIN_GROUP_NAMES
                        and (not target_short or _short_username(v) == target_short)
                    ]
                    if effective_display and effective_display not in merged_variants:
                        merged_variants.insert(0, effective_display)
                merged_groups = _merge_group_observations(
                    identity.observed_groups or [], defaults["observed_groups"]
                )
                merged_privs = _merge_privilege_observations(
                    identity.observed_privileges or [], defaults["observed_privileges"]
                )
                merged_rdp = _merge_rdp_observations(
                    identity.rdp_destinations or [], defaults["rdp_destinations"]
                )
                identity.sid = effective_sid
                identity.display_name = effective_display
                existing_first = (
                    identity.first_seen if _is_valid_evidence_ts(identity.first_seen) else None
                )
                identity.first_seen = _earliest_timestamp(existing_first, defaults["first_seen"])
                identity.last_seen = _latest_timestamp(identity.last_seen, defaults["last_seen"])
                identity.system_names = list(
                    dict.fromkeys((identity.system_names or []) + (defaults["system_names"] or []))
                )
                identity.artifact_sources = list(
                    dict.fromkeys(
                        (identity.artifact_sources or []) + (defaults["artifact_sources"] or [])
                    )
                )
                identity.username_variants = merged_variants
                identity.profile_paths = list(
                    dict.fromkeys(
                        (identity.profile_paths or []) + (defaults["profile_paths"] or [])
                    )
                )
                identity.observed_groups = merged_groups
                identity.observed_privileges = merged_privs
                identity.rdp_destinations = merged_rdp
                identity.is_machine_account = identity.display_name.endswith("$")
                identity.account_type = derive_account_type(
                    identity.display_name,
                    is_machine=identity.is_machine_account,
                    artifact_sources=identity.artifact_sources or [],
                )
                if identity.id is not None:
                    to_update[identity.id] = identity
                    keep_ids.add(identity.id)
                if identity.sid:
                    existing_by_sid[identity.sid.upper()] = identity
                existing_by_name[identity.display_name] = identity

        if to_create:
            created_objs = OrganizationIdentity.objects.bulk_create(to_create)
            for obj in created_objs:
                if obj.id is not None:
                    keep_ids.add(obj.id)
        if to_update:
            OrganizationIdentity.objects.bulk_update(
                list(to_update.values()),
                fields=_IDENTITY_SYNC_UPDATE_FIELDS,
            )

        if aggregation_complete:
            # Remove rows no longer present in sync result
            OrganizationIdentity.objects.filter(organization=org).exclude(id__in=keep_ids).delete()

            # Normalize display_name casing/domain form instead of deleting rows.
            to_normalize: list[OrganizationIdentity] = []
            for ident in OrganizationIdentity.objects.filter(organization=org):
                canonical = normalize_username_canonical(ident.display_name)
                if canonical and canonical != ident.display_name:
                    ident.display_name = canonical
                    to_normalize.append(ident)
            if to_normalize:
                OrganizationIdentity.objects.bulk_update(to_normalize, ["display_name"])
        else:
            logger.warning(
                "Skipping identity prune for org=%s due to incomplete ES aggregation",
                org.id,
            )

        synced_count = OrganizationIdentity.objects.filter(organization=org).count()
    return {"synced_count": synced_count, "created": len(to_create), "updated": len(to_update)}


def sync_case_users_from_es(case: "Organization") -> int:
    """Celery-compatible wrapper: return synced identity count."""
    result = sync_organization_identities(case)
    return int(result.get("synced_count") or 0)


def query_user_activity(
    es: Elasticsearch,
    case_name: str,
    username_or_variants: str | list[str],
    size: int = 100,
    from_: int = 0,
    sid: str | None = None,
) -> dict[str, Any]:
    """
    Query ES across user-bearing indices for documents matching name variants and/or SID.
    Returns {"hits": [...], "total": N}.
    """
    if isinstance(username_or_variants, str):
        usernames = [username_or_variants]
    else:
        usernames = [u for u in username_or_variants if u]

    should: list[dict] = []
    if usernames:
        if len(usernames) == 1:
            should.append({"term": {"actor.user.name.keyword": usernames[0]}})
        else:
            should.append(
                {"bool": {"should": [{"term": {"actor.user.name.keyword": u}} for u in usernames]}}
            )
    if is_valid_identity_sid(sid):
        should.append({"term": {"actor.user.uid.keyword": sid.strip()}})
        should.append({"term": {"actor.user.uid": sid.strip()}})

    if not should:
        return {"hits": [], "total": 0}

    index_str = ",".join(USER_BEARING_INDICES)
    body = {
        "from": from_,
        "size": size,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {"bool": {"should": should, "minimum_should_match": 1}},
                ]
            }
        },
        "track_total_hits": True,
    }
    try:
        resp = es.search(index=index_str, body=body, ignore_unavailable=True, allow_no_indices=True)
    except Exception as e:
        if "keyword" in str(e).lower() or "field" in str(e).lower():
            should_fallback: list[dict] = []
            if usernames:
                if len(usernames) == 1:
                    should_fallback.append({"term": {"actor.user.name": usernames[0]}})
                else:
                    should_fallback.append(
                        {"bool": {"should": [{"term": {"actor.user.name": u}} for u in usernames]}}
                    )
            if is_valid_identity_sid(sid):
                should_fallback.append({"term": {"actor.user.uid": sid.strip()}})
            body["query"]["bool"]["must"][1] = {
                "bool": {"should": should_fallback, "minimum_should_match": 1}
            }
            resp = es.search(
                index=index_str, body=body, ignore_unavailable=True, allow_no_indices=True
            )
        else:
            raise
    total = resp.get("hits", {}).get("total") or {}
    if isinstance(total, dict):
        total = total.get("value", 0)
    else:
        total = total or 0
    hits = [hit.get("_source") or {} for hit in resp.get("hits", {}).get("hits") or []]
    return {"hits": hits, "total": total}


SESSION_WIPE_WINDOW = timedelta(hours=1)
SESSION_NOTES_REBOOT = (
    "LogonId hex values may recycle after reboot; sessions are not split by boot in v1."
)
_LOGON_START_CODES = frozenset({"4624"})
_LOGON_END_CODES = frozenset({"4634", "4647"})
_WIPE_CODES = frozenset({"1102", "104"})


def _identity_actor_should(
    *,
    sid: str | None = None,
    username_variants: list[str] | None = None,
) -> list[dict]:
    should: list[dict] = []
    if is_valid_identity_sid(sid):
        should.append({"term": {"actor.user.uid.keyword": sid.strip()}})
        should.append({"term": {"actor.user.uid": sid.strip()}})
    for name in username_variants or []:
        if not name:
            continue
        should.append({"term": {"actor.user.name.keyword": name}})
        should.append({"term": {"actor.user.name": name}})
    return should


def _normalize_logon_id(value: Any) -> str | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s or s in ("-", "0x0", "0x00"):
        return None
    return s


def _event_logon_id(src: dict[str, Any]) -> str | None:
    """Resolve Windows LogonId from OCSF or legacy/root EventData fields.

    Prefer ``actor.session.uid`` (OCSF session) then ``unmapped.logon_id``, then
    root/flattened Subject|Target LogonId (common on generic 1008 EVTX where
    fields were copied to the document root but not always indexed).
    """
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    actor = src.get("actor") if isinstance(src.get("actor"), dict) else {}
    session = actor.get("session") if isinstance(actor.get("session"), dict) else {}
    for candidate in (
        session.get("uid"),
        unmapped.get("logon_id"),
        src.get("SubjectLogonId"),
        src.get("TargetLogonId"),
        src.get("SubjectLogonID"),
        src.get("TargetLogonID"),
    ):
        lid = _normalize_logon_id(candidate)
        if lid:
            return lid
    event_data = src.get("event_data")
    if isinstance(event_data, dict):
        for key, val in event_data.items():
            leaf = str(key).rsplit(".", 1)[-1].lower()
            if leaf in (
                "subjectlogonid",
                "targetlogonid",
                "logonid",
            ):
                lid = _normalize_logon_id(val)
                if lid:
                    return lid
    # Nested preserved EventData / UserData (stringified or dict)
    raw_ed = unmapped.get("evtx_event_data")
    if isinstance(raw_ed, dict):
        for key in ("SubjectLogonId", "TargetLogonId", "LogonId"):
            lid = _normalize_logon_id(raw_ed.get(key))
            if lid:
                return lid
    return None


def _logon_id_fanout_should(logon_id: str) -> list[dict[str, Any]]:
    """ES clauses that match a LogonId across OCSF, legacy root, and search_blob."""
    return [
        {"term": {"actor.session.uid": logon_id}},
        {"term": {"unmapped.logon_id": logon_id}},
        {"term": {"unmapped.logon_id.keyword": logon_id}},
        {"term": {"SubjectLogonId": logon_id}},
        {"term": {"TargetLogonId": logon_id}},
        {"term": {"event_data.SubjectLogonId": logon_id}},
        {"term": {"event_data.TargetLogonId": logon_id}},
        {"match_phrase": {"search_blob": logon_id}},
    ]


def build_session_search_path(
    org_id: int | str,
    *,
    system_name: str,
    logon_id: str,
) -> str:
    """Org-relative Search URL: host filter + LogonId via classic ``q`` (search_blob).

    Prefer ``q`` over ``unmapped.logon_id`` alone — many remnant EVTX (4798/5379)
    only carry SubjectLogonId in ``_source`` / ``search_blob``, not first-class fields.
    """
    df = [
        {"f": "system_name", "op": "eq", "v": system_name},
    ]
    q = f"index=evtx&q={quote(logon_id)}&df={quote(json.dumps(df, separators=(',', ':')))}"
    return f"/organization/{org_id}/search?{q}"


def _accumulate_session_hit(
    groups: dict[tuple[str, str], dict[str, Any]],
    src: dict[str, Any],
    *,
    logon_id: str | None = None,
) -> None:
    lid = logon_id or _event_logon_id(src)
    system_name = str(src.get("system_name") or "").strip()
    if not lid or not system_name:
        return
    key = (system_name, lid)
    meta = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    code = str(meta.get("event_code") or unmapped.get("event_id") or "").strip()
    ts = _parse_hit_time(src)
    g = groups.get(key)
    if g is None:
        g = {
            "logon_id": lid,
            "system_name": system_name,
            "codes": set(),
            "times": [],
            "linked": set(),
            "logon_types": [],
            "is_rdp": False,
            "member_wipe": False,
        }
        groups[key] = g
    if code:
        g["codes"].add(code)
        if code in _WIPE_CODES:
            g["member_wipe"] = True
    if ts is not None:
        g["times"].append(ts)
    linked = _normalize_logon_id(unmapped.get("linked_logon_id"))
    if linked:
        g["linked"].add(linked)
    lt = unmapped.get("logon_type")
    if lt is None and src.get("logon_type_id") is not None:
        lt = src.get("logon_type_id")
    if lt is not None:
        try:
            g["logon_types"].append(int(lt))
        except (TypeError, ValueError):
            pass
    if unmapped.get("is_rdp"):
        g["is_rdp"] = True


def _extract_hits_total(resp: dict[str, Any] | None) -> int | None:
    total = ((resp or {}).get("hits") or {}).get("total")
    if isinstance(total, dict):
        val = total.get("value")
        return int(val) if isinstance(val, (int, float)) else None
    if isinstance(total, (int, float)):
        return int(total)
    return None


def _session_time_aggs(resp: dict[str, Any] | None) -> tuple[datetime | None, datetime | None]:
    aggs = (resp or {}).get("aggregations") or {}
    if not isinstance(aggs, dict):
        return None, None
    min_dt = _bucket_ts(aggs, "min_ts")
    max_dt = _bucket_ts(aggs, "max_ts")
    if max_dt is not None and not _is_valid_evidence_ts(max_dt):
        max_dt = None
    return min_dt, max_dt


def query_identity_sessions(
    es: Elasticsearch,
    case_name: str,
    *,
    sid: str | None = None,
    username_variants: list[str] | None = None,
    size: int = 2000,
    org_id: int | str | None = None,
) -> list[dict[str, Any]]:
    """Return ReconstructedSession dicts grouped by (system_name, logon_id).

    Discovery is identity-scoped (any EVTX touching the identity). LogonId is
    read from ``actor.session.uid``, ``unmapped.logon_id``, or root Subject/Target
    LogonId on the document. Each session is then expanded host-wide via
    search_blob / session uid so wipe remnants (4798/5379/…) are counted even
    when only the clearer 1102 had ``unmapped.logon_id`` promoted.
    """
    should = _identity_actor_should(sid=sid, username_variants=username_variants)
    if not should:
        return []

    # Do not require indexed logon_id fields — generic EVTX often only has
    # SubjectLogonId in _source (dynamic:false) / search_blob.
    body = {
        "size": size,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {"bool": {"should": should, "minimum_should_match": 1}},
                ]
            }
        },
    }
    try:
        resp = es.search(index="evtx", body=body, ignore_unavailable=True, allow_no_indices=True)
    except Exception as e:
        logger.warning("Identity reconstructed sessions query failed: %s", e)
        return []

    # Discovery: find (host, LogonId) keys only — do not count yet (expand
    # is authoritative and would otherwise double-count the discovery hits).
    discovered: set[tuple[str, str]] = set()
    for hit in (resp.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        lid = _event_logon_id(src)
        system_name = str(src.get("system_name") or "").strip()
        if lid and system_name:
            discovered.add((system_name, lid))

    groups: dict[tuple[str, str], dict[str, Any]] = {}
    # Expand each discovered session to all host EVTX sharing that LogonId.
    for system_name, logon_id in discovered:
        expand_body = {
            "size": min(size, 500),
            "track_total_hits": True,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": case_name}},
                        {"term": {"system_name": system_name}},
                        {
                            "bool": {
                                "should": _logon_id_fanout_should(logon_id),
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            },
            "aggs": {
                "min_ts": {"min": {"field": "@timestamp"}},
                "max_ts": {"max": {"field": "@timestamp"}},
            },
        }
        try:
            expand_resp = es.search(
                index="evtx",
                body=expand_body,
                ignore_unavailable=True,
                allow_no_indices=True,
            )
        except Exception as e:
            logger.warning(
                "Identity session fan-out failed for %s/%s: %s",
                system_name,
                logon_id,
                e,
            )
            continue
        for hit in (expand_resp.get("hits") or {}).get("hits") or []:
            _accumulate_session_hit(groups, hit.get("_source") or {}, logon_id=logon_id)
        if (system_name, logon_id) in groups:
            g_cur = groups[(system_name, logon_id)]
            agg_first, agg_last = _session_time_aggs(expand_resp)
            if agg_first is not None:
                g_cur["agg_first"] = agg_first
            if agg_last is not None:
                g_cur["agg_last"] = agg_last
            total_hits = _extract_hits_total(expand_resp)
            if total_hits is not None:
                g_cur["total_events"] = total_hits
        # If fan-out returned nothing (mapping gaps), keep a stub from discovery.
        if (system_name, logon_id) not in groups:
            for hit in (resp.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                if (
                    str(src.get("system_name") or "").strip() == system_name
                    and _event_logon_id(src) == logon_id
                ):
                    _accumulate_session_hit(groups, src, logon_id=logon_id)

    # Host-level 1102/104 overlap (clearer LogonId may differ).
    host_wipe_windows: dict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
    wipe_hosts = {sys for (sys, _) in groups.keys()}
    if wipe_hosts:
        wipe_body = {
            "size": 200,
            "query": {
                "bool": {
                    "must": [
                        {"term": {"case_name": case_name}},
                        {"terms": {"system_name": list(wipe_hosts)}},
                        {
                            "bool": {
                                "should": [
                                    {"term": {"metadata.event_code": "1102"}},
                                    {"term": {"metadata.event_code": "104"}},
                                    {"term": {"unmapped.event_id": 1102}},
                                    {"term": {"unmapped.event_id": 104}},
                                ],
                                "minimum_should_match": 1,
                            }
                        },
                    ]
                }
            },
        }
        try:
            wipe_resp = es.search(
                index="evtx", body=wipe_body, ignore_unavailable=True, allow_no_indices=True
            )
            for hit in (wipe_resp.get("hits") or {}).get("hits") or []:
                src = hit.get("_source") or {}
                sys = str(src.get("system_name") or "").strip()
                ts = _parse_hit_time(src)
                if sys and ts is not None:
                    host_wipe_windows[sys].append(
                        (ts - SESSION_WIPE_WINDOW, ts + SESSION_WIPE_WINDOW)
                    )
        except Exception as e:
            logger.warning("Identity session wipe-signal query failed: %s", e)

    results: list[dict[str, Any]] = []
    for (system_name, logon_id), g in groups.items():
        times: list[datetime] = g["times"]
        first_dt = g.get("agg_first") or (min(times) if times else None)
        last_dt = g.get("agg_last") or (max(times) if times else None)
        first_seen = _iso(first_dt)
        last_seen = _iso(last_dt)
        codes: set[str] = g["codes"]
        completeness = session_completeness(codes)
        signals: list[str] = []
        if g["member_wipe"]:
            signals.append("security_log_cleared")
        elif first_dt and last_dt:
            for w0, w1 in host_wipe_windows.get(system_name, []):
                if first_dt <= w1 and last_dt >= w0:
                    signals.append("security_log_cleared")
                    break
        code_list = sorted(codes)
        priority = ("1102", "104", "4798", "5379", "4672", "4627", "4624", "4634", "4647")
        sample = [c for c in priority if c in codes] + [c for c in code_list if c not in priority]
        sample = sample[:8]
        logon_type = g["logon_types"][0] if g["logon_types"] else None
        linked = next(iter(g["linked"]), None)
        search_path = None
        if org_id is not None:
            search_path = build_session_search_path(
                org_id, system_name=system_name, logon_id=logon_id
            )
        results.append(
            {
                "logon_id": logon_id,
                "system_name": system_name,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "event_count": max(int(g.get("total_events") or 0), len(times), 1),
                "completeness": completeness,
                "signals": signals,
                "sample_event_codes": sample,
                "linked_logon_id": linked,
                "logon_type": logon_type,
                "is_rdp": bool(g["is_rdp"]) or None,
                "search_query": (
                    f"system_name:{system_name} AND (actor.session.uid:{logon_id} "
                    f'OR unmapped.logon_id:{logon_id} OR search_blob:"{logon_id}")'
                ),
                "search_path": search_path,
                "notes": SESSION_NOTES_REBOOT,
            }
        )

    results.sort(
        key=lambda r: (r.get("last_seen") or "", r.get("event_count") or 0),
        reverse=True,
    )
    return results


def _project_session_event(src: dict[str, Any]) -> dict[str, Any]:
    """Slim EVTX projection for session timeline labels (REQ-ID-023d).

    Keeps fields needed by Action descriptions (``evtxEventSummary``): credential
    count, return code, target, caller process, scheduled-task name, without
    shipping full ``evtx_raw`` trees.
    """
    meta = src.get("metadata") if isinstance(src.get("metadata"), dict) else {}
    unmapped = src.get("unmapped") if isinstance(src.get("unmapped"), dict) else {}
    src_ep = src.get("src_endpoint") if isinstance(src.get("src_endpoint"), dict) else {}
    finding = src.get("finding_info") if isinstance(src.get("finding_info"), dict) else None
    resources = src.get("resources") if isinstance(src.get("resources"), list) else None
    process = src.get("process") if isinstance(src.get("process"), dict) else {}
    target_user = src.get("user") if isinstance(src.get("user"), dict) else {}
    ed = (
        unmapped.get("evtx_event_data") if isinstance(unmapped.get("evtx_event_data"), dict) else {}
    )
    evtx_sys = unmapped.get("evtx_system") if isinstance(unmapped.get("evtx_system"), dict) else {}

    actor = src.get("actor") if isinstance(src.get("actor"), dict) else {}
    user = actor.get("user") if isinstance(actor.get("user"), dict) else {}

    projected_unmapped: dict[str, Any] = {
        "event_id": unmapped.get("event_id"),
        "logon_type": unmapped.get("logon_type"),
        "channel": unmapped.get("channel"),
        "is_rdp": unmapped.get("is_rdp"),
    }
    for key in (
        "count_of_credentials_returned",
        "return_code",
        "credential_read_succeeded",
        "credential_target",
        "read_operation",
        "credential_read_type",
        "cleared_log_channel",
    ):
        if unmapped.get(key) is not None:
            projected_unmapped[key] = unmapped.get(key)
    if evtx_sys.get("keywords") is not None:
        projected_unmapped["evtx_system"] = {"keywords": evtx_sys.get("keywords")}
    # Minimal EventData for 4798/5379 labels when first-class fields are absent
    ed_keep = {
        k: ed.get(k)
        for k in (
            "SubjectUserName",
            "SubjectDomainName",
            "TargetUserName",
            "TargetSid",
            "CallerProcessName",
            "CallerProcessId",
            "ClientProcessId",
            "TargetName",
            "TaskName",
            "CountOfCredentialsReturned",
            "ReturnCode",
        )
        if ed.get(k) is not None
    }
    if ed_keep:
        projected_unmapped["evtx_event_data"] = ed_keep

    projected: dict[str, Any] = {
        "type": src.get("type") or "evtx",
        "@timestamp": src.get("@timestamp")
        if src.get("@timestamp") is not None
        else src.get("time"),
        "system_name": src.get("system_name"),
        "class_uid": src.get("class_uid"),
        "disposition_id": src.get("disposition_id"),
        "metadata": {
            "event_code": meta.get("event_code"),
            "log_name": meta.get("log_name"),
        },
        "unmapped": projected_unmapped,
    }
    if user.get("name") or user.get("uid") or user.get("domain"):
        projected["actor"] = {
            "user": {k: user.get(k) for k in ("name", "uid", "domain") if user.get(k)}
        }
    if target_user.get("name") or target_user.get("uid"):
        projected["user"] = {
            k: target_user.get(k) for k in ("name", "uid", "domain") if target_user.get(k)
        }
    proc_out: dict[str, Any] = {}
    if process.get("name"):
        proc_out["name"] = process.get("name")
    if process.get("pid") is not None:
        proc_out["pid"] = process.get("pid")
    file_obj = process.get("file") if isinstance(process.get("file"), dict) else {}
    if file_obj.get("path"):
        proc_out["file"] = {"path": file_obj.get("path")}
    if proc_out:
        projected["process"] = proc_out
    if src.get("logon_type_id") is not None:
        projected["logon_type_id"] = src.get("logon_type_id")
    if src.get("message"):
        projected["message"] = src.get("message")
    if src_ep.get("ip"):
        projected["src_endpoint"] = {"ip": src_ep.get("ip")}
    if resources:
        slim_resources = []
        for r in resources:
            if not isinstance(r, dict):
                continue
            slim: dict[str, Any] = {}
            if r.get("desc"):
                slim["desc"] = r.get("desc")
            if r.get("name"):
                slim["name"] = r.get("name")
            if r.get("type"):
                slim["type"] = r.get("type")
            if slim:
                slim_resources.append(slim)
        if slim_resources:
            projected["resources"] = slim_resources
    if finding and (finding.get("title") or finding.get("desc")):
        projected["finding_info"] = {k: finding.get(k) for k in ("title", "desc") if finding.get(k)}
    return projected


def query_session_events_with_meta(
    es: Elasticsearch,
    case_name: str,
    *,
    system_name: str,
    logon_id: str,
    size: int = 500,
) -> dict[str, Any]:
    """Return chronological slim EVTX hits plus true ES total/earliest/latest."""
    lid = _normalize_logon_id(logon_id)
    host = str(system_name or "").strip()
    if not lid or not host:
        return {"results": [], "total": 0, "earliest": None, "latest": None}

    size = max(1, min(int(size or 500), 500))
    body = {
        "size": size,
        "track_total_hits": True,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {"term": {"system_name": host}},
                    {
                        "bool": {
                            "should": _logon_id_fanout_should(lid),
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
        "aggs": {
            "min_ts": {"min": {"field": "@timestamp"}},
            "max_ts": {"max": {"field": "@timestamp"}},
        },
    }
    try:
        resp = es.search(index="evtx", body=body, ignore_unavailable=True, allow_no_indices=True)
    except Exception as e:
        logger.warning("Session events query failed for %s/%s: %s", host, lid, e)
        return {"results": [], "total": 0, "earliest": None, "latest": None}

    results: list[dict[str, Any]] = []
    for hit in (resp.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        if not isinstance(src, dict):
            continue
        results.append(_project_session_event(src))

    agg_first, agg_last = _session_time_aggs(resp)
    total = _extract_hits_total(resp)
    return {
        "results": results,
        "total": max(int(total or 0), len(results)),
        "earliest": _iso(agg_first),
        "latest": _iso(agg_last),
    }


def query_session_events(
    es: Elasticsearch,
    case_name: str,
    *,
    system_name: str,
    logon_id: str,
    size: int = 500,
) -> list[dict[str, Any]]:
    """Return chronological slim EVTX hits for one (system_name, logon_id) session."""
    return query_session_events_with_meta(
        es, case_name, system_name=system_name, logon_id=logon_id, size=size
    )["results"]


def _parse_hit_time(src: dict[str, Any]) -> datetime | None:
    raw = src.get("@timestamp") or src.get("time")
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        # EVTX OCSF time is often unix ms
        try:
            ms = float(raw)
            if ms > 1e12:
                return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
            if ms > 1e9:
                return datetime.fromtimestamp(ms, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def session_completeness(event_codes: set[str]) -> str:
    has_start = bool(event_codes & _LOGON_START_CODES)
    has_end = bool(event_codes & _LOGON_END_CODES)
    if has_start and has_end:
        return "complete"
    if has_start:
        return "open_ended"
    return "inferred"


def resolve_identities_for_session_id(
    es: Elasticsearch, case_name: str, session_id: str, org: "Organization"
) -> list:
    """Find OrganizationIdentity rows matching a logon/session id in EVTX."""
    from .models import OrganizationIdentity

    body = {
        "size": 50,
        "query": {
            "bool": {
                "must": [
                    {"term": {"case_name": case_name}},
                    {
                        "bool": {
                            "should": [
                                {"term": {"unmapped.logon_id": session_id}},
                                {"term": {"unmapped.logon_id.keyword": session_id}},
                                {"term": {"actor.session.uid": session_id}},
                                {"term": {"actor.session.uid.keyword": session_id}},
                                {"term": {"unmapped.ts_session_id": session_id}},
                                {"term": {"unmapped.ts_session_id.keyword": session_id}},
                                {"term": {"event_data.SubjectLogonId": session_id}},
                                {"term": {"event_data.TargetLogonId": session_id}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
        "_source": ["actor.user.uid", "actor.user.name"],
    }
    try:
        resp = es.search(index="evtx", body=body, ignore_unavailable=True, allow_no_indices=True)
    except Exception:
        return []

    sids: set[str] = set()
    names: set[str] = set()
    for hit in (resp.get("hits") or {}).get("hits") or []:
        actor = ((hit.get("_source") or {}).get("actor") or {}).get("user") or {}
        if is_valid_identity_sid(actor.get("uid")):
            sids.add(actor["uid"].strip().upper())
        if actor.get("name") and is_likely_username(actor["name"]):
            names.add(normalize_username_canonical(actor["name"]))
            names.add(actor["name"])

    qs = OrganizationIdentity.objects.filter(organization=org)
    from django.db.models import Q

    q = Q()
    if sids:
        # Match case-insensitively by filtering in Python if needed
        matched = [i for i in qs.filter(sid__isnull=False) if (i.sid or "").upper() in sids]
        if matched:
            return matched
    if names:
        q |= Q(display_name__in=list(names))
        for n in names:
            q |= Q(username_variants__icontains=n)
        return list(qs.filter(q).distinct())
    return []
