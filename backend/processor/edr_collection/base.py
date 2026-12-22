"""Collection backend protocol."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from processor.models import AcquisitionJob, System

from .types import CapabilityResult, CollectionPlan

if TYPE_CHECKING:
    from django.contrib.auth.models import User


class CollectionBackend(ABC):
    provider_id: str

    @abstractmethod
    def capability(self, system: System) -> CapabilityResult:
        raise NotImplementedError

    def translate(self, plan: CollectionPlan) -> CollectionPlan:
        return plan

    @abstractmethod
    def start(
        self,
        job: AcquisitionJob,
        plan: CollectionPlan,
        *,
        actor: User | None = None,
        on_progress=None,
    ) -> dict[str, Any]:
        raise NotImplementedError

    def poll(self, job: AcquisitionJob) -> dict[str, Any]:
        return {"status": job.status}

    def cancel(self, job: AcquisitionJob) -> dict[str, Any]:
        return {"success": False, "error": "Cancel is not supported for this provider yet."}

    def finish(self, job: AcquisitionJob) -> dict[str, Any]:
        return {"success": True}
