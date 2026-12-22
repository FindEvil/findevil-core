"""
Post-process Elasticsearch queries produced from Sigma rules for EVTX OCSF documents.

Security 4624 is ingested as class_uid 3002 (network/interactive logon) or 4005 (RDP
LogonType 7/10). Sigma maps 4624 statically to 3002. This module expands class_uid
filters so 4624 rules match both applicable classes without dropping RDP semantics.
"""

from __future__ import annotations

import copy
from typing import Any

from .ocsf_field_mappings import (
    OCSF_CLASS_UID_AUTHENTICATION,
    OCSF_CLASS_UID_RDP_ACTIVITY,
    SIGMA_4624_CLASS_UIDS,
)

_EVENT_CODE_4624_VALUES = frozenset({"4624", 4624})


def _is_4624_event_code_clause(clause: dict[str, Any]) -> bool:
    term = clause.get("term")
    if not isinstance(term, dict):
        return False
    for key in ("metadata.event_code", "metadata.event_code.keyword"):
        if key in term and term[key] in _EVENT_CODE_4624_VALUES:
            return True
    return False


def _class_uid_term_value(clause: dict[str, Any]) -> int | None:
    term = clause.get("term")
    if isinstance(term, dict) and "class_uid" in term:
        try:
            return int(term["class_uid"])
        except (TypeError, ValueError):
            return None
    return None


def _expand_class_uid_clause(clause: dict[str, Any]) -> dict[str, Any]:
    """Replace class_uid:3002 with should [3002, 4005] when this is a 4624 auth rule."""
    val = _class_uid_term_value(clause)
    if val != OCSF_CLASS_UID_AUTHENTICATION:
        return clause
    return {
        "bool": {
            "should": [
                {"term": {"class_uid": OCSF_CLASS_UID_AUTHENTICATION}},
                {"term": {"class_uid": OCSF_CLASS_UID_RDP_ACTIVITY}},
            ],
            "minimum_should_match": 1,
        }
    }


def _walk_bool(node: dict[str, Any], has_4624_event_code: bool) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in node.items():
        if key in ("must", "filter", "should", "must_not") and isinstance(val, list):
            new_list = []
            local_has_4624 = has_4624_event_code
            for item in val:
                if isinstance(item, dict) and _is_4624_event_code_clause(item):
                    local_has_4624 = True
            for item in val:
                if not isinstance(item, dict):
                    new_list.append(item)
                    continue
                if "bool" in item:
                    new_list.append(_walk_bool_node(item))
                elif (
                    local_has_4624 and _class_uid_term_value(item) == OCSF_CLASS_UID_AUTHENTICATION
                ):
                    new_list.append(_expand_class_uid_clause(item))
                else:
                    new_list.append(_walk_bool_node(item) if "bool" in item else item)
            out[key] = new_list
        else:
            out[key] = val
    return out


def _walk_bool_node(node: dict[str, Any]) -> dict[str, Any]:
    if "bool" in node and isinstance(node["bool"], dict):
        return {"bool": _walk_bool(node["bool"], False)}
    return node


def expand_evtx_4624_class_uid_filters(query: dict[str, Any]) -> dict[str, Any]:
    """
    Return a copy of an ES query with Authentication class_uid expanded for 4624 rules.

    Only applies when the query also constrains metadata.event_code to 4624 in the same
    bool.must / bool.filter clause list.
    """
    if not query:
        return query
    result = copy.deepcopy(query)
    if "bool" in result and isinstance(result["bool"], dict):
        result["bool"] = _walk_bool(result["bool"], False)
    return result


def rule_targets_4624_authentication(
    class_uid_filter: int | None, event_code: str | int | None
) -> bool:
    """True when a Sigma rule targets Security 4624 with Authentication class."""
    if str(event_code) != "4624":
        return False
    return class_uid_filter in (OCSF_CLASS_UID_AUTHENTICATION, None)


def expected_class_uids_for_event_code(event_code: str | int | None) -> tuple[int, ...]:
    if str(event_code) == "4624":
        return SIGMA_4624_CLASS_UIDS
    return ()
