"""Optional Investigation AI hooks registered by the enterprise app (Core has no AI code)."""

from __future__ import annotations

from typing import Any, Callable

_after_detection_run: Callable[[Any], None] | None = None


def register_after_detection_run_hook(fn: Callable[[Any], None]) -> None:
    global _after_detection_run
    _after_detection_run = fn


def maybe_enqueue_auto_triage_after_detection_run(run: Any) -> None:
    if _after_detection_run is None:
        return
    _after_detection_run(run)


def clear_forensics_ai_hooks() -> None:
    global _after_detection_run
    _after_detection_run = None
