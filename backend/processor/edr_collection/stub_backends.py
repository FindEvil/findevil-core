"""Stub backends for providers that cannot start collections yet."""

from __future__ import annotations

from typing import Any

from processor.models import AcquisitionJob, System

from .base import CollectionBackend
from .linked_providers import providers_linked_to_system
from .types import CapabilityResult, CollectionPlan


class _NotSupportedBackend(CollectionBackend):
    def __init__(self, provider_id: str, reason: str) -> None:
        self.provider_id = provider_id
        self._reason = reason

    def capability(self, system: System) -> CapabilityResult:
        if self.provider_id not in providers_linked_to_system(system):
            return CapabilityResult(
                state="not_supported",
                reason=f"This host is not linked to {self.provider_id}.",
            )
        return CapabilityResult(state="not_supported", reason=self._reason)

    def start(
        self,
        job: AcquisitionJob,
        plan: CollectionPlan,
        *,
        actor=None,
        on_progress=None,
    ) -> dict[str, Any]:
        return {"success": False, "error": self._reason}


class FortiEDRCollectionBackend(_NotSupportedBackend):
    def __init__(self) -> None:
        super().__init__(
            "fortiedr",
            "Starting a saved collection profile is not supported on FortiEDR.",
        )
