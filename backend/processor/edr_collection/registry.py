"""Registry of collection backends by provider id."""

from __future__ import annotations

from .base import CollectionBackend
from .falcon_backend import FalconCollectionBackend
from .sentinelone_backend import SentinelOneCollectionBackend
from .stub_backends import FortiEDRCollectionBackend
from .velociraptor_backend import VelociraptorCollectionBackend

_BACKENDS: dict[str, CollectionBackend] = {
    "falcon": FalconCollectionBackend(),
    "velociraptor": VelociraptorCollectionBackend(),
    "sentinelone": SentinelOneCollectionBackend(),
    "fortiedr": FortiEDRCollectionBackend(),
}


def list_provider_ids() -> list[str]:
    return list(_BACKENDS.keys())


def get_collection_backend(provider_id: str) -> CollectionBackend | None:
    return _BACKENDS.get((provider_id or "").strip().lower())
