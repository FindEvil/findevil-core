"""Provider resolution and job dispatch."""

from __future__ import annotations

from typing import Any

from processor.models import AcquisitionJob, System

from .linked_providers import providers_linked_to_system
from .registry import get_collection_backend
from .types import COLLECTION_STARTABLE_STATES

_CHOOSE_EDR_MESSAGE = "Choose which EDR"


def resolve_manual_provider(system: System, provider: str | None) -> tuple[str | None, str | None]:
    """
    Resolve provider for a manual acquisition start.

    Returns (provider_id, error_message).
    """
    requested = (provider or "").strip().lower() or None
    linked = providers_linked_to_system(system)

    if requested:
        backend = get_collection_backend(requested)
        if backend is None:
            return None, f"Unknown collection provider: {requested}"
        cap = backend.capability(system)
        if cap.state not in COLLECTION_STARTABLE_STATES:
            return None, cap.reason or "Collection is not supported on this EDR."
        if requested not in linked:
            return None, f"This host is not linked to {requested}."
        return requested, None

    startable: list[str] = []
    for provider_id in linked:
        backend = get_collection_backend(provider_id)
        if backend is None:
            continue
        cap = backend.capability(system)
        if cap.state in COLLECTION_STARTABLE_STATES:
            startable.append(provider_id)

    if len(startable) == 1:
        return startable[0], None
    if len(startable) > 1:
        return None, _CHOOSE_EDR_MESSAGE

    # Legacy single-Falcon hosts: fall back when linked list is empty but Falcon metadata exists.
    if not linked:
        fallback = get_collection_backend("falcon")
        if fallback:
            cap = fallback.capability(system)
            if cap.state in COLLECTION_STARTABLE_STATES:
                return "falcon", None
            if cap.reason:
                return None, cap.reason

    # Surface the first linked provider's capability reason when nothing is startable.
    for provider_id in linked:
        backend = get_collection_backend(provider_id)
        if backend is None:
            continue
        cap = backend.capability(system)
        if cap.reason:
            return None, cap.reason
    return None, "Collection is not supported on any EDR linked to this host."


def dispatch_collection_job(
    job_id: int,
    *,
    on_progress=None,
) -> dict[str, Any]:
    """Run a queued acquisition job through the provider backend."""
    job = (
        AcquisitionJob.objects.select_related("system", "organization", "initiated_by")
        .filter(id=job_id)
        .first()
    )
    if not job:
        return {"success": False, "error": "Acquisition job not found."}

    provider = (job.provider or "falcon").strip().lower()
    backend = get_collection_backend(provider)
    if backend is None:
        job.status = AcquisitionJob.STATUS_FAILED
        job.error = f"Unknown collection provider: {provider}"
        job.save(update_fields=["status", "error"])
        return {"success": False, "error": job.error}

    plan_dict = job.plan if isinstance(job.plan, dict) else {}
    from .types import CollectionLimits, CollectionPlan, PlanStep

    steps = []
    for entry in plan_dict.get("steps") or []:
        if not isinstance(entry, dict):
            continue
        steps.append(
            PlanStep(
                label=str(entry.get("label") or ""),
                remote_path=str(entry.get("remote_path") or ""),
                native=str(entry.get("native") or entry.get("remote_path") or ""),
                status=entry.get("status") or "ok",
                reason=str(entry.get("reason") or ""),
            )
        )
    limits_raw = plan_dict.get("limits") if isinstance(plan_dict.get("limits"), dict) else {}
    limits = CollectionLimits(
        max_bytes=limits_raw.get("max_bytes"),
        max_file_size=limits_raw.get("max_file_size"),
        timeout_seconds=limits_raw.get("timeout_seconds"),
    )
    plan = CollectionPlan(steps=steps, limits=limits)
    plan = backend.translate(plan)
    return backend.start(job, plan, actor=job.initiated_by, on_progress=on_progress)
