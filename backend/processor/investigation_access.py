"""Investigation case access via edition policy (#668)."""

from __future__ import annotations

from django.contrib.auth.models import AbstractBaseUser

from .edition import get_access_policy


def user_can_access_investigation_case(
    user: AbstractBaseUser, organization_id: int, case_id: str
) -> bool:
    return get_access_policy().can_access_investigation_case(user, organization_id, case_id)


def filter_investigation_cases_queryset(user: AbstractBaseUser, organization_id: int, queryset):
    return get_access_policy().filter_investigation_cases(user, organization_id, queryset)
