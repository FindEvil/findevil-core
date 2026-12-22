"""Azure Blob Storage connection tests (native azure-storage-blob SDK)."""

from __future__ import annotations

import logging
import re

from ..models import OrganizationStorageBackend
from .base import StorageBackendBase

logger = logging.getLogger(__name__)

# Storage account names are 3–24 lowercase letters and digits.
_AZURE_STORAGE_ACCOUNT_RE = re.compile(r"^[a-z0-9]{3,24}$")
# Container names: 3–63 lowercase letters, digits, and hyphens.
_AZURE_CONTAINER_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])?$")


def is_valid_azure_storage_account(account_name: str) -> bool:
    return bool(account_name and _AZURE_STORAGE_ACCOUNT_RE.fullmatch(account_name.strip()))


def is_valid_azure_container(container: str) -> bool:
    cleaned = (container or "").strip()
    return bool(cleaned and _AZURE_CONTAINER_RE.fullmatch(cleaned))


def build_azure_blob_account_url(account_name: str) -> str:
    """Return the server-built Blob service URL (no user-supplied endpoints)."""
    name = (account_name or "").strip()
    if not is_valid_azure_storage_account(name):
        raise ValueError(f"Invalid Azure storage account name: {account_name!r}")
    return f"https://{name}.blob.core.windows.net"


# Backwards-compatible name for in-flight imports/tests.
build_azure_s3_endpoint = build_azure_blob_account_url


class AzureBlobStorageBackend(StorageBackendBase):
    """Verify read/write access to an Azure Blob container."""

    provider = OrganizationStorageBackend.PROVIDER_AZURE_BLOB

    def test_connection(self) -> tuple[bool, str]:
        account_name = (self.config.get("account_name") or "").strip()
        container = (self.config.get("container") or "").strip()
        account_key = (self.credentials.get("account_key") or "").strip()
        sas_token = (self.credentials.get("sas_token") or "").strip()

        if not account_name or not container or (not account_key and not sas_token):
            return (
                False,
                "account_name, container, and account_key are required.",
            )

        if not is_valid_azure_storage_account(account_name):
            return (
                False,
                "Invalid storage account name. Use 3–24 lowercase letters and digits.",
            )
        if not is_valid_azure_container(container):
            return (
                False,
                "Invalid container name. Use lowercase letters, digits, and hyphens.",
            )

        try:
            from azure.core.exceptions import AzureError, HttpResponseError
        except ImportError:
            return False, "azure-storage-blob is not installed on the server."

        try:
            from .azure_blob_client import build_azure_blob_object_client
            from .s3_client import app_storage_prefix

            adapter = build_azure_blob_object_client(self.config, self.credentials)
            adapter.head_bucket(Bucket=container)
            prefix = app_storage_prefix()
            adapter.list_objects_v2(Bucket=container, Prefix=prefix, MaxKeys=1)
            return (
                True,
                f"Successfully connected to Azure container '{container}'.",
            )
        except HttpResponseError as e:
            msg = str(getattr(e, "message", None) or getattr(e, "reason", None) or e)
            logger.warning("Azure Blob connection test failed: %s", msg)
            return False, f"Azure Blob connection failed: {msg}"
        except (AzureError, ValueError) as e:
            logger.warning("Azure Blob connection test failed: %s", e)
            return False, f"Azure Blob connection failed: {e}"
