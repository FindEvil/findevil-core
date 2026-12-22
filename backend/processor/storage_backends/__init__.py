"""Cloud storage backend connectors for organization forensic data."""

from .aws_s3 import AwsS3StorageBackend
from .base import StorageBackendBase, test_storage_connection
from .oracle_oss import OracleOssStorageBackend
from .resolver import get_storage_backend_for_organization, get_storage_record_for_organization
from .upload import acquisition_object_key, persist_and_upload_acquisition

__all__ = [
    "StorageBackendBase",
    "test_storage_connection",
    "AwsS3StorageBackend",
    "OracleOssStorageBackend",
    "get_storage_backend_for_organization",
    "get_storage_record_for_organization",
    "acquisition_object_key",
    "persist_and_upload_acquisition",
]
