"""
Tier 1 user/identity-bearing artifact helpers.

Implementation lives in ``identity_artifacts`` (SID-first Identity module).
This module re-exports the public surface for backward-compatible imports.
"""

from .identity_artifacts import (  # noqa: F401
    EMPTY_REASON_GROUPS,
    EMPTY_REASON_PRIVILEGES,
    EMPTY_REASON_RDP,
    HIGH_PRIVILEGE_ALLOWLIST,
    USER_BEARING_INDICES,
    WELL_KNOWN_LOCAL_OR_AMBIGUOUS,
    aggregate_identity_candidates,
    aggregate_users_for_case,
    derive_account_type,
    get_case_name_for_es,
    get_es_client,
    get_system_name_for_es,
    has_high_privilege,
    is_likely_username,
    is_valid_identity_sid,
    lock_system_name_for_es,
    merge_identity_candidates,
    normalize_username_canonical,
    query_identity_sessions,
    query_user_activity,
    resolve_identities_for_session_id,
    sync_case_users_from_es,
    sync_organization_identities,
)

__all__ = [
    "EMPTY_REASON_GROUPS",
    "EMPTY_REASON_PRIVILEGES",
    "EMPTY_REASON_RDP",
    "HIGH_PRIVILEGE_ALLOWLIST",
    "USER_BEARING_INDICES",
    "WELL_KNOWN_LOCAL_OR_AMBIGUOUS",
    "aggregate_identity_candidates",
    "aggregate_users_for_case",
    "derive_account_type",
    "get_case_name_for_es",
    "get_es_client",
    "get_system_name_for_es",
    "has_high_privilege",
    "is_likely_username",
    "is_valid_identity_sid",
    "lock_system_name_for_es",
    "merge_identity_candidates",
    "normalize_username_canonical",
    "query_identity_sessions",
    "query_user_activity",
    "resolve_identities_for_session_id",
    "sync_case_users_from_es",
    "sync_organization_identities",
]
