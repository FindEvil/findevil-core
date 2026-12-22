"""Shared types for collection planning and capability reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

CapabilityState = Literal[
    "supported",
    "limited",
    "needs_permission",
    "not_supported",
    "unknown",
]

StepStatus = Literal["ok", "unsupported"]

COLLECTION_STARTABLE_STATES: frozenset[CapabilityState] = frozenset(
    {"supported", "limited", "unknown"}
)


@dataclass(frozen=True)
class CapabilityResult:
    state: CapabilityState
    reason: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"state": self.state, "reason": self.reason}


@dataclass(frozen=True)
class PlanStep:
    label: str
    remote_path: str
    native: str
    status: StepStatus
    reason: str = ""

    def to_dict(self) -> dict[str, str]:
        payload = {
            "label": self.label,
            "remote_path": self.remote_path,
            "native": self.native,
            "status": self.status,
        }
        if self.reason:
            payload["reason"] = self.reason
        return payload


@dataclass(frozen=True)
class CollectionLimits:
    max_bytes: int | None = None
    max_file_size: int | None = None
    timeout_seconds: int | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.max_bytes is not None:
            out["max_bytes"] = self.max_bytes
        if self.max_file_size is not None:
            out["max_file_size"] = self.max_file_size
        if self.timeout_seconds is not None:
            out["timeout_seconds"] = self.timeout_seconds
        return out


@dataclass(frozen=True)
class CollectionPlan:
    steps: list[PlanStep]
    limits: CollectionLimits = field(default_factory=CollectionLimits)
    notice: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "steps": [step.to_dict() for step in self.steps],
            "limits": self.limits.to_dict(),
        }
        if self.notice:
            payload["notice"] = self.notice
        return payload

    @property
    def supported_count(self) -> int:
        return sum(1 for step in self.steps if step.status == "ok")

    @property
    def unsupported_count(self) -> int:
        return sum(1 for step in self.steps if step.status == "unsupported")


@dataclass(frozen=True)
class ProfileCapabilitySummary:
    profile_id: str
    supported: int
    unsupported: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "supported": self.supported,
            "unsupported": self.unsupported,
        }
