"""Pure collection planner: profile → provider-specific steps (no I/O)."""

from __future__ import annotations

from processor.acquisition_profiles import AcquisitionProfile
from processor.models import System

from .linked_providers import (
    PROVIDER_FALCON,
    PROVIDER_FORTIEDR,
    PROVIDER_SENTINELONE,
    PROVIDER_VELOCIRAPTOR,
)
from .sentinelone_planner import build_sentinelone_plan
from .types import CollectionLimits, CollectionPlan, PlanStep

_FORTIEDR_UNSUPPORTED_REASON = "Starting a saved collection profile is not supported on FortiEDR."


def _step_for_falcon(artifact_label: str, remote_path: str) -> PlanStep:
    return PlanStep(
        label=artifact_label,
        remote_path=remote_path,
        native=remote_path,
        status="ok",
    )


def _step_for_fortiedr(artifact_label: str, remote_path: str) -> PlanStep:
    return PlanStep(
        label=artifact_label,
        remote_path=remote_path,
        native=remote_path,
        status="unsupported",
        reason=_FORTIEDR_UNSUPPORTED_REASON,
    )


def plan(
    profile: AcquisitionProfile,
    system: System,
    provider: str,
    *,
    sentinelone_tier: str | None = None,
) -> CollectionPlan:
    """Build a collection plan without network access or DB writes."""
    if provider == PROVIDER_SENTINELONE:
        tier = sentinelone_tier
        meta = system.system_metadata or {}
        if not tier and isinstance(meta.get("edr_sentinelone_tier"), str):
            tier = meta.get("edr_sentinelone_tier")
        return build_sentinelone_plan(profile, system, tier=tier)

    steps: list[PlanStep] = []

    if provider == PROVIDER_VELOCIRAPTOR:
        # One-drive rule + path normalization via the pure translator.
        from processor.edr_connectors.velociraptor.translate import (
            DEFAULT_TIMEOUT_SECONDS,
            translate_paths,
        )

        paths = [artifact.remote_path for artifact in profile.artifacts]
        _spec, normalized = translate_paths(paths, max_file_size=1)
        for artifact, item in zip(profile.artifacts, normalized, strict=True):
            if item.status == "ok":
                steps.append(
                    PlanStep(
                        label=artifact.label,
                        remote_path=artifact.remote_path,
                        native=item.glob,
                        status="ok",
                    )
                )
            else:
                steps.append(
                    PlanStep(
                        label=artifact.label,
                        remote_path=artifact.remote_path,
                        native=artifact.remote_path,
                        status="unsupported",
                        reason=item.reason,
                    )
                )
        limits = CollectionLimits(timeout_seconds=DEFAULT_TIMEOUT_SECONDS)
        return CollectionPlan(steps=steps, limits=limits)

    for artifact in profile.artifacts:
        if provider == PROVIDER_FALCON:
            steps.append(_step_for_falcon(artifact.label, artifact.remote_path))
        elif provider == PROVIDER_FORTIEDR:
            steps.append(_step_for_fortiedr(artifact.label, artifact.remote_path))
        else:
            steps.append(
                PlanStep(
                    label=artifact.label,
                    remote_path=artifact.remote_path,
                    native=artifact.remote_path,
                    status="unsupported",
                    reason=f"Unknown collection provider: {provider}",
                )
            )

    limits = CollectionLimits()
    if provider == PROVIDER_FALCON:
        limits = CollectionLimits(timeout_seconds=3600)
    return CollectionPlan(steps=steps, limits=limits)
