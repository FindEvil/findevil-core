"""Capability matrix payloads for systems."""

from __future__ import annotations

from processor.acquisition_profiles import list_profiles
from processor.models import System

from .linked_providers import providers_linked_to_system
from .planner import plan
from .registry import get_collection_backend
from .types import ProfileCapabilitySummary


def build_system_collection_capabilities(system: System) -> dict:
    providers_payload = []
    for provider_id in providers_linked_to_system(system):
        backend = get_collection_backend(provider_id)
        if backend is None:
            continue
        cap = backend.capability(system)
        profiles_summary: list[ProfileCapabilitySummary] = []
        for profile in list_profiles(system.os):
            profile_plan = plan(profile, system, provider_id)
            profiles_summary.append(
                ProfileCapabilitySummary(
                    profile_id=profile.id,
                    supported=profile_plan.supported_count,
                    unsupported=profile_plan.unsupported_count,
                )
            )
        providers_payload.append(
            {
                "provider": provider_id,
                "state": cap.state,
                "reason": cap.reason,
                "profiles": [item.to_dict() for item in profiles_summary],
            }
        )
    return {"system_id": system.id, "providers": providers_payload}
