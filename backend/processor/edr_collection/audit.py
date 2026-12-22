"""Collection audit events with secret stripping."""

from __future__ import annotations

import re
from typing import Any

from django.contrib.auth.models import User

from processor.models import AcquisitionJob, CollectionAuditEvent, Organization, System

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----",
    re.DOTALL,
)

_SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|secret|password|token|private[_-]?key|client[_-]?secret|"
    r"credential|authorization|bearer|session[_-]?token|access[_-]?key)",
    re.IGNORECASE,
)


def _strip_pem(text: str) -> str:
    return _PEM_BLOCK.sub("[redacted-pem]", text)


def sanitize_audit_value(value: Any) -> Any:
    """Recursively drop secret-like keys and PEM material from audit payloads."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if _SECRET_KEY_RE.search(str(key)):
                continue
            cleaned[key] = sanitize_audit_value(item)
        return cleaned
    if isinstance(value, list):
        return [sanitize_audit_value(item) for item in value]
    if isinstance(value, str):
        return _strip_pem(value)
    return value


def job_selection_audit_fields(job: AcquisitionJob) -> dict[str, str]:
    """Selection metadata persisted on the job at start time."""
    summary = job.summary if isinstance(job.summary, dict) else {}
    fields: dict[str, str] = {}
    selection_type = summary.get("selection_type")
    profile_name = summary.get("profile_name")
    if isinstance(selection_type, str) and selection_type:
        fields["selection_type"] = selection_type
    if isinstance(profile_name, str) and profile_name:
        fields["profile_name"] = profile_name
    return fields


def record_collection_audit_event(
    *,
    organization: Organization,
    event_type: str,
    provider: str = "",
    system: System | None = None,
    job: AcquisitionJob | None = None,
    actor_user: User | None = None,
    actor_label: str = "",
    details: dict[str, Any] | None = None,
) -> CollectionAuditEvent:
    safe_details = sanitize_audit_value(details or {})
    return CollectionAuditEvent.objects.create(
        organization=organization,
        system=system,
        acquisition_job=job,
        event_type=event_type,
        provider=provider,
        actor_user=actor_user,
        actor_label=actor_label,
        details=safe_details,
    )
