"""Per-organization Velociraptor size caps (AC 31a)."""

from __future__ import annotations

from dataclasses import dataclass

from processor.models import (
    VELOCIRAPTOR_DEFAULT_MAX_COLLECTION_BYTES,
    VELOCIRAPTOR_DEFAULT_MAX_FILE_BYTES,
    VELOCIRAPTOR_GIB,
    VELOCIRAPTOR_MAX_COLLECTION_GIB,
)

GIB = VELOCIRAPTOR_GIB
DEFAULT_MAX_FILE_BYTES = VELOCIRAPTOR_DEFAULT_MAX_FILE_BYTES
DEFAULT_MAX_COLLECTION_BYTES = VELOCIRAPTOR_DEFAULT_MAX_COLLECTION_BYTES
MAX_COLLECTION_GIB = VELOCIRAPTOR_MAX_COLLECTION_GIB
MIN_GIB = 1


class LimitValidationError(ValueError):
    """Plain-language limit validation failure."""


@dataclass(frozen=True)
class SizeLimits:
    max_file_bytes: int
    max_collection_bytes: int

    @property
    def max_file_gib(self) -> int:
        return self.max_file_bytes // GIB

    @property
    def max_collection_gib(self) -> int:
        return self.max_collection_bytes // GIB

    def to_api_dict(self) -> dict[str, int]:
        return {
            "max_file_gib": self.max_file_gib,
            "max_collection_gib": self.max_collection_gib,
            "max_file_bytes": self.max_file_bytes,
            "max_collection_bytes": self.max_collection_bytes,
        }


def default_limits() -> SizeLimits:
    return SizeLimits(
        max_file_bytes=DEFAULT_MAX_FILE_BYTES,
        max_collection_bytes=DEFAULT_MAX_COLLECTION_BYTES,
    )


def limits_from_gib(*, max_file_gib: int, max_collection_gib: int) -> SizeLimits:
    """Validate whole-GiB inputs and return byte caps.

    Rules (AC 31a): whole GiB, at least 1, per-file never larger than
    per-collection, at most 1024 GiB per collection.
    """
    try:
        file_gib = int(max_file_gib)
        collection_gib = int(max_collection_gib)
    except (TypeError, ValueError) as exc:
        raise LimitValidationError("Size limits must be whole numbers of GiB.") from exc

    if file_gib != max_file_gib or collection_gib != max_collection_gib:
        raise LimitValidationError("Size limits must be whole numbers of GiB.")
    if file_gib < MIN_GIB or collection_gib < MIN_GIB:
        raise LimitValidationError("Size limits must be at least 1 GiB.")
    if collection_gib > MAX_COLLECTION_GIB:
        raise LimitValidationError(f"Per-collection limit cannot exceed {MAX_COLLECTION_GIB} GiB.")
    if file_gib > collection_gib:
        raise LimitValidationError("Per-file limit cannot be larger than the per-collection limit.")

    return SizeLimits(
        max_file_bytes=file_gib * GIB,
        max_collection_bytes=collection_gib * GIB,
    )


def assert_file_within_cap(size_bytes: int, max_file_bytes: int) -> None:
    """Exactly the cap passes; cap + 1 byte fails."""
    if int(size_bytes) > int(max_file_bytes):
        raise LimitValidationError(
            "This file is larger than the organization's per-file Velociraptor "
            "limit. An admin can raise the limit."
        )


def assert_collection_within_cap(size_bytes: int, max_collection_bytes: int) -> None:
    if int(size_bytes) > int(max_collection_bytes):
        raise LimitValidationError(
            "This collection is larger than the organization's per-collection "
            "Velociraptor limit. An admin can raise the limit."
        )
