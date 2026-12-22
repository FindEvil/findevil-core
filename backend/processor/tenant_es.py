"""Elasticsearch query scoping for tenant isolation."""

from __future__ import annotations

import copy
from typing import Any

from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from .es_indices import CASE_ARTIFACT_ES_INDICES as CASE_ARTIFACT_ES_INDICES
from .tenant_permissions import (
    ORGANIZATION_FORBIDDEN_BODY,
    get_user_organization_id,
    is_staff_user,
    log_cross_tenant_attempt,
)


def get_allowed_case_names(user) -> list[str] | None:
    """None means no filter (staff); empty list means unassigned tenant."""
    from .edition import get_access_policy

    return get_access_policy().get_allowed_es_case_names(user)


def _append_case_name_values(found: list[str], raw: Any) -> None:
    if isinstance(raw, str):
        found.append(raw)
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                found.append(item)


def _extract_case_name_terms(obj: Any) -> list[str]:
    """Collect case_name values from a DSL query tree (best-effort)."""
    found: list[str] = []
    _SINGLE_VALUE_CLAUSES = ("term", "match", "match_phrase", "prefix", "wildcard")

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for clause in _SINGLE_VALUE_CLAUSES:
                payload = node.get(clause)
                if isinstance(payload, dict) and "case_name" in payload:
                    _append_case_name_values(found, payload["case_name"])
            terms_payload = node.get("terms")
            if isinstance(terms_payload, dict) and "case_name" in terms_payload:
                _append_case_name_values(found, terms_payload["case_name"])
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(obj)
    return found


def _contains_global_aggregation(node: Any) -> bool:
    """Return True when an ES DSL subtree uses a global aggregation (ignores query filter)."""
    if isinstance(node, dict):
        if "global" in node and isinstance(node.get("global"), dict):
            return True
        for val in node.values():
            if _contains_global_aggregation(val):
                return True
    elif isinstance(node, list):
        for item in node:
            if _contains_global_aggregation(item):
                return True
    return False


def validate_client_case_name(body: dict, allowed: list[str]) -> Response | None:
    """Reject DSL that filters case_name outside the tenant's allowed set."""
    if not allowed:
        return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
    allowed_set = set(allowed)
    for term_val in _extract_case_name_terms(body):
        if term_val not in allowed_set:
            return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
    return None


def inject_case_name_filter(body: dict, case_names: list[str]) -> dict:
    """Merge mandatory case_name filter(s) into the DSL body as non-scoring filter."""
    if not case_names:
        return body
    scoped = copy.deepcopy(body)
    if len(case_names) == 1:
        clause: dict[str, Any] = {"term": {"case_name": case_names[0]}}
    else:
        clause = {
            "bool": {
                "should": [{"term": {"case_name": n}} for n in case_names],
                "minimum_should_match": 1,
            }
        }

    query = scoped.get("query")
    if query is None:
        scoped["query"] = {"bool": {"filter": [clause]}}
        return scoped

    if isinstance(query, dict) and "bool" in query and isinstance(query["bool"], dict):
        bool_q = query["bool"]
        # In ES, a bool with only `should` defaults minimum_should_match to 1,
        # which drops to 0 once `filter` is added on the same bool node.
        has_only_should = (
            bool(bool_q.get("should"))
            and not bool_q.get("must")
            and not bool_q.get("filter")
            and "minimum_should_match" not in bool_q
        )
        if has_only_should:
            scoped["query"] = {"bool": {"must": [query], "filter": [clause]}}
            return scoped
        filter_raw = bool_q.get("filter")
        if filter_raw is None:
            filters: list[Any] = []
        elif isinstance(filter_raw, list):
            filters = list(filter_raw)
        else:
            filters = [filter_raw]
        filters.append(clause)
        bool_q["filter"] = filters
    else:
        scoped["query"] = {"bool": {"must": [query], "filter": [clause]}}
    return scoped


def scope_search_body_for_user(
    request: Request, body: dict, endpoint: str
) -> tuple[dict, Response | None]:
    """Apply tenant case_name scoping; return (scoped_body, error_response)."""
    if is_staff_user(request.user):
        return body, None
    allowed = get_allowed_case_names(request.user)
    if not allowed:
        log_cross_tenant_attempt(
            user=request.user,
            requested_org_id=None,
            endpoint=endpoint,
        )
        return body, Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
    err = validate_client_case_name(body, allowed)
    if err is not None:
        log_cross_tenant_attempt(
            user=request.user,
            requested_org_id=get_user_organization_id(request.user),
            endpoint=endpoint,
        )
        return body, err
    if _contains_global_aggregation(body):
        log_cross_tenant_attempt(
            user=request.user,
            requested_org_id=get_user_organization_id(request.user),
            endpoint=endpoint,
        )
        return body, Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)
    scoped = inject_case_name_filter(body, allowed)
    from .edition import get_search_scoper

    return get_search_scoper().scope_query(request.user, scoped), None
