"""Object key validation for tenant-scoped storage."""

from __future__ import annotations

from ..models import Organization, System
from .s3_client import app_storage_prefix, build_object_key


class ObjectKeyPolicyError(ValueError):
    pass


def org_storage_prefix(org: Organization) -> str:
    folder = (org.folder_path or org.name or "").strip().strip("/")
    if not folder:
        raise ObjectKeyPolicyError("Organization folder_path is not configured.")
    return build_object_key(app_storage_prefix(), folder)


def system_storage_prefix(org: Organization, system: System) -> str:
    system_folder = (system.folder_path or system.name or "").strip().strip("/")
    if not system_folder:
        raise ObjectKeyPolicyError("System folder_path is not configured.")
    return build_object_key(org_storage_prefix(org), system_folder)


def assert_object_key_for_system(org: Organization, system: System, object_key: str) -> None:
    key = (object_key or "").strip().lstrip("/")
    if not key:
        raise ObjectKeyPolicyError("object_key is required.")
    prefix = system_storage_prefix(org, system)
    if not key.startswith(prefix + "/") and key != prefix:
        raise ObjectKeyPolicyError("object_key is outside the organization's system prefix.")
