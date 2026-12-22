"""Edition boundary contracts and Find Evil Core limit enforcement (#687).

Shared code in ``processor`` depends only on these protocols and defaults.
Proprietary Find Evil Forensics modules (when present) register an
``EditionProvider`` during Django app startup. If no enterprise provider is
registered (or ``FE_EDITION=core``), everything fails closed to Find Evil Core.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from django.core.exceptions import ValidationError

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser


class Edition(str, Enum):
    CORE = "core"
    FORENSICS = "forensics"


CORE_MAX_ORGANIZATIONS = 1
CORE_MAX_TEAMMATES = 3

CORE_ORGANIZATION_LIMIT_CODE = "core_organization_limit"
CORE_TEAMMATE_LIMIT_CODE = "core_teammate_limit"

CORE_ORGANIZATION_LIMIT_MESSAGE = (
    "Find Evil Core supports a single organization. "
    "Upgrade to Find Evil Forensics for multi-organization support."
)
CORE_TEAMMATE_LIMIT_MESSAGE = (
    "Find Evil Core supports up to 3 active teammates. "
    "Upgrade to Find Evil Forensics for larger teams."
)


class CoreLimitExceeded(ValidationError):
    """Raised when an operation exceeds a Find Evil Core edition limit."""

    def __init__(self, message: str, *, code: str) -> None:
        self.limit_code = code
        super().__init__(message, code=code)


@runtime_checkable
class AccessPolicy(Protocol):
    """Controls organization/workspace access rules for the active edition."""

    def can_access_organization(self, user: AbstractBaseUser, organization_id: int) -> bool: ...

    def get_allowed_es_case_names(self, user: AbstractBaseUser) -> list[str] | None:
        """None means no ES case_name filter (staff). Empty list denies search."""
        ...

    def can_access_investigation_case(
        self,
        user: AbstractBaseUser,
        organization_id: int,
        case_id: str,
    ) -> bool: ...

    def filter_investigation_cases(
        self, user: AbstractBaseUser, organization_id: int, queryset: Any
    ) -> Any: ...

    def get_accessible_organization_ids(self, user: AbstractBaseUser) -> list[int] | None:
        """Organization ids visible in lists; None means all (staff only)."""
        ...


@runtime_checkable
class SearchScoper(Protocol):
    """Controls how search queries are scoped across organizations/cases."""

    def scope_query(self, user: AbstractBaseUser, body: dict[str, Any]) -> dict[str, Any]: ...


@runtime_checkable
class AuditSink(Protocol):
    """Receives compliance audit events in editions that enable audit logging."""

    def record(self, event_type: str, payload: dict[str, Any]) -> None: ...


@runtime_checkable
class StorageQuotaPolicy(Protocol):
    """Evaluates per-organization storage quotas when enabled."""

    def max_bytes_for_organization(self, organization_id: int) -> int | None: ...


@runtime_checkable
class ClusterConfig(Protocol):
    """Describes Elasticsearch topology expectations for the active edition."""

    @property
    def is_clustered(self) -> bool: ...


class CoreAccessPolicy:
    """Single-workspace default access policy for Find Evil Core."""

    def can_access_organization(self, user: AbstractBaseUser, organization_id: int) -> bool:
        from .tenant_permissions import get_user_organization_id, is_staff_user

        if is_staff_user(user):
            return True
        user_org_id = get_user_organization_id(user)
        if user_org_id is None:
            return False
        return user_org_id == int(organization_id)

    def get_allowed_es_case_names(self, user: AbstractBaseUser) -> list[str] | None:
        from .tenant_permissions import get_user_organization_id, is_staff_user
        from .user_artifacts import get_case_name_for_es

        if is_staff_user(user):
            return None
        org_id = get_user_organization_id(user)
        if org_id is None:
            return []
        from .models import Organization

        case = Organization.objects.filter(id=org_id).first()
        if case is None:
            return []
        return [get_case_name_for_es(case)]

    def can_access_investigation_case(
        self,
        user: AbstractBaseUser,
        organization_id: int,
        case_id: str,
    ) -> bool:
        from .tenant_permissions import is_staff_user

        if is_staff_user(user):
            return True
        from .models import InvestigationCase

        case = InvestigationCase.objects.filter(organization_id=organization_id, id=case_id).first()
        if case is None:
            return False
        return case.created_by_id == user.id

    def filter_investigation_cases(
        self, user: AbstractBaseUser, organization_id: int, queryset: Any
    ) -> Any:
        from .tenant_permissions import is_staff_user

        if is_staff_user(user):
            return queryset
        return queryset.filter(created_by=user)

    def get_accessible_organization_ids(self, user: AbstractBaseUser) -> list[int] | None:
        from .tenant_permissions import get_user_organization_id, is_staff_user

        if is_staff_user(user):
            return None
        org_id = get_user_organization_id(user)
        if org_id is None:
            return []
        return [int(org_id)]


class CoreSearchScoper:
    """Single-workspace search scoper for Find Evil Core."""

    def scope_query(self, user: AbstractBaseUser, body: dict[str, Any]) -> dict[str, Any]:
        return body


class CoreAuditSink:
    """No-op compliance audit sink for Find Evil Core."""

    def record(self, event_type: str, payload: dict[str, Any]) -> None:
        return None


class CoreStorageQuotaPolicy:
    """Unbounded per-organization storage quota policy for Find Evil Core."""

    def max_bytes_for_organization(self, organization_id: int) -> int | None:
        return None


class CoreClusterConfig:
    """Single-node Elasticsearch topology for Find Evil Core."""

    @property
    def is_clustered(self) -> bool:
        return False


@dataclass(frozen=True)
class EditionProvider:
    """Active edition metadata and extension-point implementations."""

    edition: Edition
    access_policy: AccessPolicy
    search_scoper: SearchScoper
    audit_sink: AuditSink
    storage_quota_policy: StorageQuotaPolicy
    cluster_config: ClusterConfig


_CORE_PROVIDER = EditionProvider(
    edition=Edition.CORE,
    access_policy=CoreAccessPolicy(),
    search_scoper=CoreSearchScoper(),
    audit_sink=CoreAuditSink(),
    storage_quota_policy=CoreStorageQuotaPolicy(),
    cluster_config=CoreClusterConfig(),
)

_registered_provider: EditionProvider | None = None


def register_edition_provider(provider: EditionProvider) -> None:
    """Register an edition provider (called by the enterprise app on startup)."""
    global _registered_provider
    _registered_provider = provider


def clear_edition_provider() -> None:
    """Reset any registered provider (intended for tests)."""
    global _registered_provider
    _registered_provider = None


def get_active_provider() -> EditionProvider:
    """Return the active edition provider, failing closed to Find Evil Core."""
    override = os.environ.get("FE_EDITION", "").strip().lower()
    if override == Edition.CORE.value:
        return _CORE_PROVIDER
    if _registered_provider is not None:
        return _registered_provider
    return _CORE_PROVIDER


def get_edition() -> Edition:
    return get_active_provider().edition


def is_core_edition() -> bool:
    return get_edition() == Edition.CORE


def is_forensics_edition() -> bool:
    return get_edition() == Edition.FORENSICS


def core_organization_limit() -> int | None:
    """Return max organizations in Core, or None when multi-org is enabled."""
    return CORE_MAX_ORGANIZATIONS if is_core_edition() else None


def core_teammate_limit() -> int | None:
    """Return max active teammates in Core, or None when unlimited."""
    return CORE_MAX_TEAMMATES if is_core_edition() else None


def get_access_policy() -> AccessPolicy:
    return get_active_provider().access_policy


def get_search_scoper() -> SearchScoper:
    return get_active_provider().search_scoper


def get_audit_sink() -> AuditSink:
    return get_active_provider().audit_sink


def get_storage_quota_policy() -> StorageQuotaPolicy:
    return get_active_provider().storage_quota_policy


def get_cluster_config() -> ClusterConfig:
    return get_active_provider().cluster_config


def edition_capabilities() -> dict[str, Any]:
    """Return a JSON-serializable summary of active edition capabilities and limits."""
    edition = get_edition()
    return {
        "edition": edition.value,
        "multi_org_enabled": edition == Edition.FORENSICS,
        "max_organizations": core_organization_limit(),
        "max_teammates": core_teammate_limit(),
    }


def check_can_create_organization() -> tuple[bool, str | None]:
    """Check whether another organization may be created in the active edition."""
    if not is_core_edition():
        return True, None
    from .models import Organization

    if Organization.objects.exists():
        return False, CORE_ORGANIZATION_LIMIT_MESSAGE
    return True, None


def check_can_add_teammate(*, exclude_user_id: int | None = None) -> tuple[bool, str | None]:
    """Check whether another active teammate may be added in the active edition."""
    if not is_core_edition():
        return True, None
    from django.contrib.auth.models import User

    qs = User.objects.filter(is_active=True)
    if exclude_user_id is not None:
        qs = qs.exclude(pk=exclude_user_id)
    if qs.count() >= CORE_MAX_TEAMMATES:
        return False, CORE_TEAMMATE_LIMIT_MESSAGE
    return True, None
