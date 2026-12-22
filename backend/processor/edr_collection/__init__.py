"""EDR collection translation layer (profiles → provider-specific collection plans)."""

from .dispatch import dispatch_collection_job, resolve_manual_provider
from .registry import get_collection_backend, list_provider_ids

__all__ = [
    "dispatch_collection_job",
    "get_collection_backend",
    "list_provider_ids",
    "resolve_manual_provider",
]
