"""Organization-scoped tenant access control for pilot multi-tenancy."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from rest_framework import status
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.response import Response

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser

logger = logging.getLogger(__name__)

ORGANIZATION_FORBIDDEN_BODY = {
    "error": "You do not have access to this organization.",
    "code": "organization_forbidden",
}

SYSTEM_FORBIDDEN_BODY = {
    "error": "You do not have access to this system.",
    "code": "system_forbidden",
}

UNASSIGNED_FORBIDDEN_BODY = {
    "error": "Your account is not assigned to an organization.",
    "code": "organization_unassigned",
}

STAFF_FORBIDDEN_BODY = {
    "error": "This action requires staff privileges.",
    "code": "staff_required",
}


def is_staff_user(user: AbstractBaseUser) -> bool:
    return bool(getattr(user, "is_staff", False) or getattr(user, "is_superuser", False))


def get_user_organization_id(user: AbstractBaseUser) -> int | None:
    """Return tenant org id, or None for staff (all orgs) / unassigned tenants."""
    if is_staff_user(user):
        return None
    from .models import UserProfile

    profile = UserProfile.objects.filter(user=user).first()
    if profile is None:
        return None
    return profile.organization_id


def user_can_access_organization(user: AbstractBaseUser, organization_id: int) -> bool:
    from .edition import get_access_policy

    return get_access_policy().can_access_organization(user, organization_id)


def user_is_tenant_assigned(user: AbstractBaseUser) -> bool:
    """True when the user may use org-scoped APIs (staff or has workspace access)."""
    if is_staff_user(user):
        return True
    from .edition import get_access_policy

    org_ids = get_access_policy().get_accessible_organization_ids(user)
    return bool(org_ids)


def user_can_access_system(user: AbstractBaseUser, system_id: int) -> bool:
    if is_staff_user(user):
        return True
    from .models import System

    org_id = System.objects.filter(id=system_id).values_list("organization_id", flat=True).first()
    if org_id is None:
        return False
    return user_can_access_organization(user, org_id)


def log_cross_tenant_attempt(
    *,
    user: AbstractBaseUser,
    requested_org_id: int | None,
    endpoint: str,
    system_id: int | None = None,
) -> None:
    logger.warning(
        "Cross-tenant access denied user_id=%s requested_org_id=%s system_id=%s endpoint=%s",
        getattr(user, "pk", None),
        requested_org_id,
        system_id,
        endpoint,
    )


def deny_organization_access(request: Request, organization_id: int, endpoint: str) -> Response:
    log_cross_tenant_attempt(
        user=request.user,
        requested_org_id=int(organization_id),
        endpoint=endpoint,
    )
    return Response(ORGANIZATION_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)


def deny_system_access(request: Request, system_id: int, endpoint: str) -> Response:
    from .models import System

    org_id = System.objects.filter(id=system_id).values_list("organization_id", flat=True).first()
    log_cross_tenant_attempt(
        user=request.user,
        requested_org_id=org_id,
        system_id=int(system_id),
        endpoint=endpoint,
    )
    return Response(SYSTEM_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)


def deny_unassigned_user(request: Request, endpoint: str) -> Response:
    logger.warning(
        "Unassigned tenant denied user_id=%s endpoint=%s",
        getattr(request.user, "pk", None),
        endpoint,
    )
    return Response(UNASSIGNED_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)


def deny_staff_required(request: Request, endpoint: str) -> Response:
    logger.warning(
        "Staff required user_id=%s endpoint=%s",
        getattr(request.user, "pk", None),
        endpoint,
    )
    return Response(STAFF_FORBIDDEN_BODY, status=status.HTTP_403_FORBIDDEN)


def check_org_access(request: Request, organization_id: int, endpoint: str) -> Response | None:
    """Return a 403 Response when access is denied, else None."""
    user = request.user
    if is_staff_user(user):
        return None
    if not user_is_tenant_assigned(user):
        return deny_unassigned_user(request, endpoint)
    if not user_can_access_organization(user, int(organization_id)):
        return deny_organization_access(request, organization_id, endpoint)
    return None


def check_system_access(request: Request, system_id: int, endpoint: str) -> Response | None:
    """Return a 403 Response when access is denied, else None."""
    user = request.user
    if is_staff_user(user):
        return None
    if not user_is_tenant_assigned(user):
        return deny_unassigned_user(request, endpoint)
    if not user_can_access_system(user, int(system_id)):
        return deny_system_access(request, system_id, endpoint)
    return None


def check_staff_access(request: Request, endpoint: str) -> Response | None:
    if is_staff_user(request.user):
        return None
    return deny_staff_required(request, endpoint)


def check_staff_to_mutate_org_integration(
    request: Request,
    endpoint: str,
    *,
    configured: bool,
) -> Response | None:
    """
    Allow any org member to perform initial integration setup; require staff to
    replace or remove configuration that is already persisted for the org.
    """
    if request.method == "GET":
        return None
    if request.method == "DELETE":
        if not configured:
            return None
        return check_staff_access(request, endpoint)
    if configured and request.method in ("PUT", "PATCH"):
        return check_staff_access(request, endpoint)
    return None


def check_tenant_assigned(request: Request, endpoint: str) -> Response | None:
    """Require staff or assigned tenant (for search APIs without org id in path)."""
    if is_staff_user(request.user):
        return None
    if not user_is_tenant_assigned(request.user):
        return deny_unassigned_user(request, endpoint)
    return None


def user_can_access_detection_group(user: AbstractBaseUser, group) -> bool:
    """Staff may access any group; tenants only their organization's groups."""
    if is_staff_user(user):
        return True
    org_id = get_user_organization_id(user)
    if org_id is None or group.organization_id is None:
        return False
    return int(group.organization_id) == int(org_id)


def detection_groups_for_user(user: AbstractBaseUser):
    from .models import DetectionGroup

    if is_staff_user(user):
        return DetectionGroup.objects.all()
    from .edition import get_access_policy

    org_ids = get_access_policy().get_accessible_organization_ids(user)
    if not org_ids:
        return DetectionGroup.objects.none()
    return DetectionGroup.objects.filter(organization_id__in=org_ids)


def check_detection_group_access(request: Request, group, endpoint: str) -> Response | None:
    if user_can_access_detection_group(request.user, group):
        return None
    if group.organization_id is not None:
        return deny_organization_access(request, int(group.organization_id), endpoint)
    return deny_staff_required(request, endpoint)


def progress_group_for_system(system_id: int) -> str:
    return f"progress_system_{int(system_id)}"


class IsOrganizationMember(BasePermission):
    """DRF permission: staff or member of organization_id in view kwargs."""

    def has_permission(self, request: Request, view) -> bool:
        organization_id = view.kwargs.get("organization_id")
        if organization_id is None:
            return True
        return user_can_access_organization(request.user, int(organization_id))
